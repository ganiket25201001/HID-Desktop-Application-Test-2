"""
Threat Analyzer Module - AI-powered file analysis engine
Implements Stage 2 (Sandbox Analysis) and Stage 3 (Threat Classification) from the USB Security Gateway pipeline.
Analyzes files on USB drives for threats using entropy analysis, PE inspection, and VirusTotal API.
"""
import os
import hashlib
import math
import logging
import threading
from typing import List, Dict, Optional, Callable
from datetime import datetime

logger = logging.getLogger(__name__)

# Threat thresholds
SCORE_THRESHOLD_DANGER = 70
SCORE_THRESHOLD_SUSPICIOUS = 35

# Risky file extensions
RISKY_EXTENSIONS = {
    '.exe', '.dll', '.bat', '.ps1', '.vbs',
    '.js', '.wsf', '.hta', '.cmd', '.scr',
    '.msi', '.jar', '.lnk', '.pif', '.com'
}

# Known safe extensions
SAFE_EXTENSIONS = {
    '.txt', '.pdf', '.jpg', '.jpeg', '.png', '.gif',
    '.bmp', '.mp3', '.mp4', '.wav', '.doc', '.docx',
    '.xls', '.xlsx', '.ppt', '.pptx', '.csv', '.md'
}


def sha256_file(filepath: str) -> str:
    """Compute SHA-256 hash of a file."""
    h = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    except (PermissionError, OSError) as e:
        logger.warning(f"Cannot hash {filepath}: {e}")
        return ""


def compute_entropy(data: bytes) -> float:
    """Compute Shannon entropy of binary data. High entropy (>7.2) suggests packed/encrypted content."""
    if not data:
        return 0.0
    length = len(data)
    freq = [0] * 256
    for byte in data:
        freq[byte] += 1
    return -sum(
        (count / length) * math.log2(count / length)
        for count in freq if count > 0
    )


def classify_verdict(score: int) -> Dict[str, str]:
    """Classify a threat score into a verdict with color and action."""
    if score >= SCORE_THRESHOLD_DANGER:
        return {"verdict": "DANGEROUS", "color": "#E74C3C", "action": "BLOCK", "icon": "🔴"}
    elif score >= SCORE_THRESHOLD_SUSPICIOUS:
        return {"verdict": "SUSPICIOUS", "color": "#F39C12", "action": "WARN", "icon": "🟡"}
    else:
        return {"verdict": "SAFE", "color": "#27AE60", "action": "ALLOW", "icon": "🟢"}


class ThreatAnalyzer:
    """Analyzes files on a drive for threats using static analysis techniques."""

    def __init__(self, vt_api_key: str = ""):
        self.vt_api_key = vt_api_key
        self._cancel = False

    def cancel(self):
        """Cancel an in-progress scan."""
        self._cancel = True

    def collect_files(self, drive_path: str) -> List[Dict]:
        """Scan a drive/directory and collect all files for analysis."""
        files = []
        try:
            for root, _, filenames in os.walk(drive_path):
                if self._cancel:
                    break
                for name in filenames:
                    full = os.path.join(root, name)
                    try:
                        size = os.path.getsize(full)
                        ext = os.path.splitext(name)[1].lower()
                        files.append({
                            "path": full,
                            "name": name,
                            "size": size,
                            "ext": ext,
                            "risky": ext in RISKY_EXTENSIONS
                        })
                    except (PermissionError, OSError):
                        pass
        except Exception as e:
            logger.error(f"Error collecting files from {drive_path}: {e}")
        logger.info(f"Collected {len(files)} files from {drive_path}")
        return files

    def analyze_file(self, file_info: Dict) -> Dict:
        """Perform full static analysis on a single file and return scored result."""
        path = file_info["path"]
        score = 0
        flags = []
        file_hash = ""

        try:
            file_hash = sha256_file(path)

            # Read file data for entropy analysis (limit to first 2MB)
            with open(path, "rb") as f:
                data = f.read(2 * 1024 * 1024)

            # VirusTotal cloud check (if API key available)
            if self.vt_api_key and file_hash:
                vt_mal, vt_sus = self._virustotal_check(file_hash)
                if vt_mal > 0:
                    score += min(vt_mal * 10, 50)
                    flags.append(f"VT: {vt_mal} engines flagged as malicious")
                if vt_sus > 0:
                    score += min(vt_sus * 3, 15)
                    flags.append(f"VT: {vt_sus} engines flagged as suspicious")

            # Entropy analysis
            ent = compute_entropy(data)
            if ent > 7.2:
                score += 25
                flags.append(f"High entropy: {ent:.2f} (possible packer/encryption)")
            elif ent > 6.5:
                score += 10
                flags.append(f"Elevated entropy: {ent:.2f}")

            # PE file analysis
            if file_info["ext"] in {'.exe', '.dll', '.scr'}:
                pe_score, pe_flags = self._analyze_pe(path)
                score += pe_score
                flags.extend(pe_flags)

            # Risky extension bonus
            if file_info["risky"]:
                score += 10
                flags.append(f"Risky file type: {file_info['ext']}")

            # Double extension trick (e.g., photo.jpg.exe)
            name_parts = file_info["name"].rsplit('.', 2)
            if len(name_parts) >= 3:
                score += 15
                flags.append("Double extension detected (social engineering)")

            # Suspicious file size (very small exe/dll = potential dropper)
            if file_info["risky"] and file_info["size"] < 5000 and file_info["ext"] in {'.exe', '.dll'}:
                score += 10
                flags.append("Suspiciously small executable")

            # Autorun detection
            if file_info["name"].lower() in {"autorun.inf", "autorun.bat", "autorun.exe"}:
                score += 30
                flags.append("Autorun file detected (common malware vector)")

        except Exception as e:
            logger.error(f"Analysis error on {path}: {e}")
            flags.append(f"Analysis error: {str(e)}")

        score = min(score, 100)
        verdict_info = classify_verdict(score)

        return {
            "file": file_info,
            "score": score,
            "flags": flags,
            "sha256": file_hash,
            **verdict_info
        }

    def _virustotal_check(self, sha256: str) -> tuple:
        """Check file hash against VirusTotal. Returns (malicious_count, suspicious_count)."""
        if not self.vt_api_key or not sha256:
            return 0, 0
        try:
            import requests
            headers = {"x-apikey": self.vt_api_key}
            r = requests.get(
                f"https://www.virustotal.com/api/v3/files/{sha256}",
                headers=headers, timeout=10
            )
            if r.status_code == 200:
                stats = r.json()["data"]["attributes"]["last_analysis_stats"]
                return stats.get("malicious", 0), stats.get("suspicious", 0)
        except Exception as e:
            logger.warning(f"VirusTotal check failed: {e}")
        return 0, 0

    def _analyze_pe(self, filepath: str) -> tuple:
        """Analyze a PE file for suspicious characteristics. Returns (score, flags)."""
        score = 0
        flags = []
        try:
            import pefile
            pe = pefile.PE(filepath)
            # Check section entropy
            suspicious_sections = []
            for section in pe.sections:
                sec_entropy = compute_entropy(section.get_data())
                if sec_entropy > 7.0:
                    sec_name = section.Name.decode('utf-8', errors='replace').strip('\x00')
                    suspicious_sections.append(sec_name)
            if suspicious_sections:
                score += len(suspicious_sections) * 15
                flags.append(f"{len(suspicious_sections)} high-entropy PE sections: {', '.join(suspicious_sections)}")

            # Check for suspicious imports
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                suspicious_dlls = {'ws2_32.dll', 'wininet.dll', 'urlmon.dll'}
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll_name = entry.dll.decode('utf-8', errors='replace').lower()
                    if dll_name in suspicious_dlls:
                        score += 5
                        flags.append(f"Network-capable import: {dll_name}")
        except ImportError:
            pass  # pefile not installed - skip PE analysis
        except Exception as e:
            logger.warning(f"PE analysis failed for {filepath}: {e}")
        return score, flags

    def run_full_scan(self, drive_path: str, progress_callback: Optional[Callable] = None) -> tuple:
        """
        Analyze an entire drive/directory and return classified results + summary.

        Args:
            drive_path: Root path to scan
            progress_callback: Optional callback(current, total, filename) for progress updates

        Returns:
            (classified_files, summary_dict)
        """
        self._cancel = False
        files = self.collect_files(drive_path)
        results = []
        total = len(files)

        for i, fi in enumerate(files):
            if self._cancel:
                break
            if progress_callback:
                progress_callback(i + 1, total, fi["name"])
            result = self.analyze_file(fi)
            results.append(result)

        return self._summarize(results)

    def _summarize(self, results: List[Dict]) -> tuple:
        """Produce an overall drive summary from individual file results."""
        verdicts = [r["verdict"] for r in results]
        counts = {
            "SAFE": verdicts.count("SAFE"),
            "SUSPICIOUS": verdicts.count("SUSPICIOUS"),
            "DANGEROUS": verdicts.count("DANGEROUS")
        }
        overall = (
            "DANGEROUS" if counts["DANGEROUS"] > 0
            else "SUSPICIOUS" if counts["SUSPICIOUS"] > 0
            else "SAFE"
        )
        max_score = max((r["score"] for r in results), default=0)

        summary = {
            "overall": overall,
            "max_score": max_score,
            "counts": counts,
            "total": len(results),
            "timestamp": datetime.now().isoformat()
        }
        return results, summary
