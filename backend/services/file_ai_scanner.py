import os
import hashlib
import mimetypes
import time
import logging
import re
from pathlib import Path

logger = logging.getLogger("CyberGuard.FileAIScanner")

scan_results = []
MAX_RESULTS = 100

# Known dangerous MIME mismatches
EXECUTABLE_MIMES = {
    'application/x-msdownload', 'application/x-executable',
    'application/x-dosexec', 'application/x-msdos-program',
    'application/vnd.microsoft.portable-executable'
}

SCRIPT_EXTENSIONS = {'.bat', '.cmd', '.ps1', '.vbs', '.js', '.wsf', '.hta'}
MACRO_EXTENSIONS = {'.docm', '.xlsm', '.pptm', '.dotm', '.xltm'}
ARCHIVE_EXTENSIONS = {'.zip', '.rar', '.7z', '.tar', '.gz'}
SAFE_IMAGE_EXTENSIONS = {'.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp', '.svg', '.ico'}
SAFE_MEDIA_EXTENSIONS = {'.mp3', '.mp4', '.avi', '.mkv', '.mov', '.wav', '.flac'}
SAFE_DOC_EXTENSIONS = {'.pdf', '.docx', '.xlsx', '.pptx', '.txt', '.csv', '.rtf'}

SUSPICIOUS_KEYWORDS = [
    'crack', 'patch', 'keygen', 'activator', 'loader', 'hack',
    'urgent', 'invoice', 'payment', 'password', 'free_', 'serial',
    'torrent', 'exploit', 'payload', 'backdoor', 'trojan', 'worm'
]

DOUBLE_EXT_DANGEROUS = {'.exe', '.bat', '.cmd', '.scr', '.ps1', '.vbs', '.js', '.com', '.msi', '.pif'}


def get_sha256(filepath, max_bytes=10_000_000):
    """Compute SHA256 hash, reading up to max_bytes to avoid blocking on huge files."""
    sha = hashlib.sha256()
    try:
        with open(filepath, 'rb') as f:
            remaining = max_bytes
            while remaining > 0:
                chunk = f.read(min(8192, remaining))
                if not chunk:
                    break
                sha.update(chunk)
                remaining -= len(chunk)
        return sha.hexdigest()
    except Exception:
        return "unknown"


def get_real_mime(filepath):
    """Get MIME type from extension mapping (stdlib) as a lightweight check."""
    guessed, _ = mimetypes.guess_type(filepath)
    return guessed or "application/octet-stream"


def check_double_extension(filename):
    """Detect double extensions like invoice.pdf.exe"""
    parts = filename.split('.')
    if len(parts) >= 3:
        real_ext = '.' + parts[-1].lower()
        if real_ext in DOUBLE_EXT_DANGEROUS:
            return True, f"Double extension detected: {filename}"
    return False, None


def check_extension_mime_mismatch(ext, mime):
    """Check if the file extension doesn't match its MIME type."""
    ext_lower = ext.lower()
    # Image extension but executable MIME
    if ext_lower in SAFE_IMAGE_EXTENSIONS and mime in EXECUTABLE_MIMES:
        return True, f"Extension {ext_lower} disguised as image but is executable"
    # PDF extension but executable
    if ext_lower == '.pdf' and mime in EXECUTABLE_MIMES:
        return True, f"Extension .pdf but MIME indicates executable"
    # Doc extension but executable
    if ext_lower in SAFE_DOC_EXTENSIONS and mime in EXECUTABLE_MIMES:
        return True, f"Extension {ext_lower} but MIME indicates executable"
    return False, None


def check_suspicious_name(filename):
    """Check filename for suspicious keywords."""
    name_lower = filename.lower()
    found = []
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in name_lower:
            found.append(kw)
    if found:
        return True, f"Suspicious keywords: {', '.join(found)}"
    return False, None


def check_pdf_js_indicators(filepath):
    """Lightweight check for JavaScript indicators in PDF files."""
    try:
        with open(filepath, 'rb') as f:
            header = f.read(min(50000, os.path.getsize(filepath)))
            content = header.decode('latin-1', errors='ignore')
            if '/JavaScript' in content or '/JS ' in content or '/OpenAction' in content:
                return True, "PDF contains JavaScript/OpenAction indicators"
    except Exception:
        pass
    return False, None


def scan_file(filepath):
    """Full AI risk analysis on a single file. Returns a scan result dict."""
    try:
        p = Path(filepath)
        if not p.exists():
            return None

        filename = p.name
        ext = p.suffix.lower()
        size = p.stat().st_size
        created = p.stat().st_ctime
        mime = get_real_mime(filepath)
        file_hash = get_sha256(filepath)

        # Check hidden/system flags (Windows)
        hidden = False
        try:
            import ctypes
            attrs = ctypes.windll.kernel32.GetFileAttributesW(str(p))
            if attrs != -1:
                hidden = bool(attrs & 0x02) or bool(attrs & 0x04)  # HIDDEN or SYSTEM
        except Exception:
            pass

        score = 0
        reasons = []

        # 1. Double extension check (+40)
        is_double, msg = check_double_extension(filename)
        if is_double:
            score += 40
            reasons.append(msg)

        # 2. Extension-MIME mismatch (+35)
        is_mismatch, msg = check_extension_mime_mismatch(ext, mime)
        if is_mismatch:
            score += 35
            reasons.append(msg)

        # 3. Script files (+25)
        if ext in SCRIPT_EXTENSIONS:
            score += 25
            reasons.append(f"Script file type: {ext}")

        # 4. Macro-enabled office (+30)
        if ext in MACRO_EXTENSIONS:
            score += 30
            reasons.append(f"Macro-enabled document: {ext}")

        # 5. Executable (+20)
        if ext in {'.exe', '.msi', '.com', '.pif', '.scr'}:
            score += 20
            reasons.append(f"Executable file: {ext}")

        # 6. Suspicious filename keywords (+20)
        is_sus, msg = check_suspicious_name(filename)
        if is_sus:
            score += 20
            reasons.append(msg)

        # 7. Hidden/system file (+15)
        if hidden:
            score += 15
            reasons.append("File has hidden/system attributes")

        # 8. PDF with JS indicators (+25)
        if ext == '.pdf':
            has_js, msg = check_pdf_js_indicators(filepath)
            if has_js:
                score += 25
                reasons.append(msg)

        # 9. Very small executable (potential dropper) (+10)
        if ext in {'.exe', '.bat', '.cmd', '.ps1'} and size < 5000:
            score += 10
            reasons.append(f"Very small executable ({size} bytes) - possible dropper")

        # 10. Safe file bonus (-20)
        if ext in SAFE_IMAGE_EXTENSIONS and not is_mismatch:
            score -= 20
            reasons.append("Common image format (low risk)")
        elif ext in SAFE_MEDIA_EXTENSIONS:
            score -= 20
            reasons.append("Common media format (low risk)")
        elif ext in SAFE_DOC_EXTENSIONS and not is_mismatch:
            score -= 10
            reasons.append("Common document format (low risk)")

        # Clamp score
        score = max(0, min(100, score))

        # Verdict
        if score >= 70:
            verdict = "dangerous"
        elif score >= 30:
            verdict = "warning"
        else:
            verdict = "safe"

        result = {
            "id": str(time.time()) + "_" + filename,
            "filename": filename,
            "extension": ext,
            "mime": mime,
            "size": size,
            "size_display": _format_size(size),
            "hash": file_hash,
            "hidden": hidden,
            "score": score,
            "verdict": verdict,
            "reasons": reasons,
            "path": filepath,
            "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        }

        # Store result
        scan_results.insert(0, result)
        if len(scan_results) > MAX_RESULTS:
            scan_results.pop()

        logger.info(f"Scanned {filename}: score={score} verdict={verdict}")
        return result

    except Exception as e:
        logger.error(f"Scan error for {filepath}: {e}")
        return None


def _format_size(b):
    for unit in ['B', 'KB', 'MB', 'GB']:
        if b < 1024:
            return f"{b:.1f} {unit}"
        b /= 1024
    return f"{b:.1f} TB"


def get_scan_results():
    return scan_results
