"""Core scanner: finds anomalous files and patterns in a directory."""

import stat
import math
from pathlib import Path


GENERATED_EXTENSIONS = {
    ".pyc", ".pyo", ".class", ".o", ".obj", ".lib", ".dll", ".dylib",
    ".so", ".a", ".exe", ".bin", ".dat", ".db", ".sqlite",
    ".log", ".tmp", ".swp", ".bak", ".orig",
}

SUSPICIOUS_FILES = {
    ".DS_Store", "Thumbs.db", ".env", ".env.local", ".env.production",
    "credentials.json", "config.json", "id_rsa", "id_ed25519",
    "npm-debug.log", "yarn-error.log",
}

IGNORED_DIRS = {
    ".git", "__pycache__", "node_modules", ".venv", "venv", "env",
    ".tox", ".eggs", "*.egg-info", ".pytest_cache", ".mypy_cache",
    ".cache", "dist", "build", ".next", ".nuxt",
}


def _should_skip(path, skip_dirs):
    for part in path.parts:
        if part in skip_dirs:
            return True
    return False


def _is_binary(path, sample_size=1024):
    try:
        with open(path, "rb") as f:
            chunk = f.read(sample_size)
            if not chunk:
                return False
            if b"\x00" in chunk:
                return True
            text_chars = bytes(range(32, 127)) + b"\n\r\t\b"
            non_text = sum(1 for b in chunk if b not in text_chars and b < 128 and b != 10 and b != 13 and b != 9)
            return non_text / len(chunk) > 0.30
    except (OSError, IOError):
        return False


def _guess_language(ext):
    ext_map = {
        ".py": "Python", ".js": "JavaScript", ".ts": "TypeScript",
        ".rs": "Rust", ".go": "Go", ".java": "Java",
        ".c": "C", ".h": "C/Header", ".cpp": "C++", ".hpp": "C++",
        ".rb": "Ruby", ".php": "PHP", ".swift": "Swift",
        ".kt": "Kotlin", ".scala": "Scala", ".r": "R",
        ".md": "Markdown", ".html": "HTML", ".css": "CSS",
        ".scss": "SCSS", ".less": "Less", ".yaml": "YAML",
        ".yml": "YAML", ".json": "JSON", ".toml": "TOML",
        ".xml": "XML", ".sql": "SQL", ".sh": "Shell",
        ".bash": "Shell", ".zsh": "Shell", ".fish": "Shell",
        ".lua": "Lua", ".pl": "Perl", ".pm": "Perl",
        ".dockerfile": "Docker", ".tf": "Terraform",
        ".vue": "Vue", ".svelte": "Svelte", ".astro": "Astro",
    }
    return ext_map.get(ext.lower(), None)


def _compute_stats(files_info):
    ext_sizes = {}
    for info in files_info:
        ext = info["ext"]
        if ext not in ext_sizes:
            ext_sizes[ext] = []
        ext_sizes[ext].append(info["size"])

    stats = {}
    for ext, sizes in ext_sizes.items():
        if len(sizes) >= 3:
            sorted_sizes = sorted(sizes)
            n = len(sorted_sizes)
            mean = sum(sorted_sizes) / n
            if n % 2 == 0:
                median = (sorted_sizes[n // 2 - 1] + sorted_sizes[n // 2]) / 2
            else:
                median = sorted_sizes[n // 2]
            variance = sum((s - mean) ** 2 for s in sorted_sizes) / n
            std_dev = math.sqrt(variance)
            stats[ext] = {
                "count": n, "mean": mean, "median": median,
                "std_dev": std_dev, "min": sorted_sizes[0], "max": sorted_sizes[-1],
            }
    return stats


def scan_dir(root_path, skip_dirs=None):
    if skip_dirs is None:
        skip_dirs = IGNORED_DIRS
    root = Path(root_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Directory not found: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Not a directory: {root}")

    files_info = []
    for entry in root.rglob("*"):
        if _should_skip(entry, skip_dirs):
            continue
        if not entry.is_file():
            continue
        try:
            st = entry.stat()
            is_bin = _is_binary(entry)
            ext = entry.suffix.lower() if entry.suffix else "(no ext)"
            language = _guess_language(ext)
            files_info.append({
                "path": str(entry.relative_to(root)),
                "full_path": str(entry),
                "size": st.st_size,
                "ext": ext,
                "language": language,
                "is_binary": is_bin,
                "mtime": st.st_mtime,
                "permissions": stat.filemode(st.st_mode),
                "name": entry.name,
            })
        except (OSError, IOError):
            continue
    return files_info


def find_anomalies(files_info):
    anomalies = []
    stats = _compute_stats(files_info)

    # 1. Oversized files (top 5% and > 1MB)
    sorted_by_size = sorted(files_info, key=lambda x: x["size"], reverse=True)
    threshold_idx = max(1, len(sorted_by_size) // 20)
    for info in sorted_by_size[:threshold_idx]:
        if info["size"] > 1024 * 1024:
            lang = f" for {info['language']}" if info["language"] else ""
            anomalies.append({
                "type": "oversized_file", "severity": "medium",
                "file": info["path"],
                "detail": f"File is {_human_size(info['size'])} — unusually large{lang}",
            })

    # 2. Statistical outliers within extension group
    for info in files_info:
        ext = info["ext"]
        if ext in stats and stats[ext]["std_dev"] > 0:
            s = stats[ext]
            z_score = (info["size"] - s["mean"]) / s["std_dev"] if s["std_dev"] > 0 else 0
            if z_score > 3.0:
                anomalies.append({
                    "type": "size_outlier", "severity": "low",
                    "file": info["path"],
                    "detail": f"Size ({_human_size(info['size'])}) is {z_score:.1f}s devs above mean for {ext}",
                })

    # 3. Suspicious filenames
    for info in files_info:
        if info["name"] in SUSPICIOUS_FILES:
            anomalies.append({
                "type": "suspicious_file", "severity": "high",
                "file": info["path"],
                "detail": f"Filename '{info['name']}' is often committed by accident, may contain secrets",
            })

    # 4. Unexpected binary files
    for info in files_info:
        if info["is_binary"] and info["size"] > 0:
            ext = info["ext"]
            if ext not in GENERATED_EXTENSIONS and ext != "(no ext)":
                path_lower = info["path"].lower()
                if "test" not in path_lower and "fixture" not in path_lower:
                    anomalies.append({
                        "type": "unexpected_binary", "severity": "low",
                        "file": info["path"],
                        "detail": f"Binary file ({_human_size(info['size'])}) with extension: {ext}",
                    })

    # 5. Empty files
    for info in files_info:
        if info["size"] == 0:
            anomalies.append({
                "type": "empty_file", "severity": "low",
                "file": info["path"],
                "detail": "File is empty (0 bytes)",
            })

    # 6. World-writable files
    for info in files_info:
        perms = info["permissions"]
        if "w" in perms[-3:] and info["name"] not in [".gitignore"]:
            anomalies.append({
                "type": "world_writable", "severity": "medium",
                "file": info["path"],
                "detail": f"File is world-writable: {perms}",
            })

    # 7. Singleton extensions (rare file types)
    ext_counts = {}
    for info in files_info:
        ext_counts[info["ext"]] = ext_counts.get(info["ext"], 0) + 1
    singleton_exts = {ext for ext, count in ext_counts.items() if count == 1}
    for info in files_info:
        if info["ext"] in singleton_exts and info["ext"] != "(no ext)":
            if info["language"] is None and info["ext"] not in GENERATED_EXTENSIONS:
                anomalies.append({
                    "type": "rare_extension", "severity": "low",
                    "file": info["path"],
                    "detail": f"Only file with extension '{info['ext']}' in project",
                })

    # Deduplicate and sort
    seen = set()
    unique = []
    for a in anomalies:
        key = (a["file"], a["type"])
        if key not in seen:
            seen.add(key)
            unique.append(a)

    severity_order = {"high": 0, "medium": 1, "low": 2}
    unique.sort(key=lambda x: (severity_order.get(x["severity"], 99), x["file"]))
    return unique


def _human_size(size_bytes):
    if size_bytes == 0:
        return "0 B"
    units = ["B", "KB", "MB", "GB", "TB"]
    magnitude = min(int(math.log(size_bytes, 1024)), len(units) - 1)
    value = size_bytes / (1024 ** magnitude)
    return f"{value:.1f} {units[magnitude]}"
