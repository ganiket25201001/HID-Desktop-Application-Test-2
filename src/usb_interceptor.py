"""
USB Port Interceptor - Monitors USB drives and triggers security analysis
"""
import win32file
import win32con
import pywintypes
import threading
import time
import logging
from typing import Optional, Callable, Set, List
from .sandbox import SandboxChannel

logger = logging.getLogger(__name__)

class USBInterceptor:
    """Monitors USB port insertions and triggers callbacks for security analysis."""
    
    def __init__(self, sandbox_channel: Optional[SandboxChannel] = None,
                 on_drive_detected: Optional[Callable] = None):
        self.sandbox = sandbox_channel
        self.on_drive_detected = on_drive_detected
        self.active = False
        self.monitored_drives: Set[str] = set()
        self._poll_interval = 2  # seconds
        
    def start_monitoring(self):
        """Start monitoring USB ports."""
        self.active = True
        # Snapshot current drives so we only alert on NEW ones
        self.monitored_drives = set(self._get_usb_drives())
        threading.Thread(target=self._monitor_loop, daemon=True).start()
        logger.info("USB interceptor started — monitoring for new drives")
        
    def _monitor_loop(self):
        """Poll for new USB drives every N seconds."""
        while self.active:
            try:
                current_drives = set(self._get_usb_drives())
                new_drives = current_drives - self.monitored_drives
                removed_drives = self.monitored_drives - current_drives

                for drive in new_drives:
                    logger.warning(f"NEW USB DRIVE DETECTED: {drive}")
                    self.monitored_drives.add(drive)
                    if self.on_drive_detected:
                        threading.Thread(
                            target=self.on_drive_detected,
                            args=(drive,),
                            daemon=True
                        ).start()

                for drive in removed_drives:
                    logger.info(f"USB drive removed: {drive}")
                    self.monitored_drives.discard(drive)

            except Exception as e:
                logger.error(f"Monitor error: {e}")

            time.sleep(self._poll_interval)
                
    def _get_usb_drives(self) -> List[str]:
        """Get currently connected removable USB drives."""
        drives = []
        for letter in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ':
            drive = f"{letter}:\\"
            try:
                drive_type = win32file.GetDriveType(drive)
                if drive_type == win32con.DRIVE_REMOVABLE:
                    drives.append(drive)
            except Exception:
                pass
        return drives

    def get_current_usb_drives(self) -> List[str]:
        """Public method to get current USB drive list."""
        return self._get_usb_drives()
        
    def stop(self):
        """Stop monitoring."""
        self.active = False
        logger.info("USB interceptor stopped")
