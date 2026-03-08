# Device Monitor Pro - Copilot Instructions

## Project Overview
Device Monitor Pro is a Windows desktop application for real-time USB/HID device monitoring with a 6-stage USB Security Gateway pipeline.

## Tech Stack
- **Language**: Python 3.8+
- **UI Framework**: CustomTkinter (dark theme)
- **Device Detection**: WMI, pywin32
- **Threat Analysis**: Entropy analysis, PE inspection, VirusTotal API
- **Build**: PyInstaller (single-file .exe), Inno Setup (installer)

## Project Structure
- `src/gui.py` - Main GUI with 6 views (Dashboard, Activity Log, Custom Scan, Sandbox, Security Gateway, User Profile)
- `src/device_manager.py` - WMI device detection
- `src/threat_analyzer.py` - File threat analysis engine (entropy, PE, VirusTotal, autorun detection)
- `src/access_controller.py` - USB access control, quarantine, and report generation
- `src/usb_interceptor.py` - USB drive insertion monitoring with callbacks
- `src/navigation.py` - Sidebar navigation component
- `src/sandbox.py` - Sandbox TCP communication channel
- `src/usb_analytics.py` - USB drive file analytics
- `src/system_activity_log.py` - Activity tracking and logging
- `src/user_profile.py` - User profile management with security credentials
- `src/theme.py` - UI theme constants and styling
- `run_dashboard.py` - Application launcher

## Key Features
- 6-stage USB Security Gateway: Port Lockdown → AI Sandbox Analysis → Threat Classification → User Decision → Key Verification → Controlled Access
- Real-time device monitoring with auto-refresh
- File quarantine system (`quarantine/` directory)
- JSON scan reports (`reports/` directory)
- USB port enable/disable via Windows registry (USBSTOR)

## Build Commands
- Run: `python run_dashboard.py`
- Build exe: `build.bat` or `python -m PyInstaller DeviceMonitorPro.spec`
- Install deps: `pip install -r requirements.txt`

## Conventions
- Use type hints throughout
- Use logging module (not print)
- Background operations in threads to keep UI responsive
- All new modules go in `src/`

