"""
Modern GUI Module for Device Monitor Pro using CustomTkinter
Provides a sleek dark-themed interface with enhanced visuals.
"""
import customtkinter as ctk
from tkinter import ttk, messagebox, filedialog
import threading
import logging
from typing import Dict, Optional, List, Any, Union
import datetime
from src.device_manager import DeviceManager
from src.user_profile import UserProfile
from src.system_activity_log import ActivityLog, ActivityType
from src.theme import Theme
from src.navigation import NavigationSidebar
from src.sandbox import SandboxManager
from src.usb_interceptor import USBInterceptor
from src.threat_analyzer import ThreatAnalyzer, classify_verdict, RISKY_EXTENSIONS
from src.access_controller import (
    apply_decision, save_report, get_saved_reports,
    get_usb_storage_status, quarantine_files,
    QUARANTINE_DIR, REPORT_DIR
)

# Set CustomTkinter appearance
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

logger = logging.getLogger(__name__)


class DashboardApp(ctk.CTk):
    """Main application class for Device Monitor Pro with CustomTkinter."""
    
    def __init__(self) -> None:
        """Initialize the modern dashboard application."""
        super().__init__()
        
        self.title("Device Monitor Pro")
        self.geometry("950x950")
        
        # Data Managers
        self.dm = DeviceManager()
        self.user_profile = UserProfile()
        self.activity_log = ActivityLog()
        self.sandbox_manager = SandboxManager()
        self.usb_interceptor = None
        self.threat_analyzer = ThreatAnalyzer()
        self.gateway_scan_results = None  # Last scan results for gateway view
        self.gateway_scan_summary = None  # Last scan summary
        
        # State variables
        self.current_devices: Dict = {}
        self.current_view: Optional[str] = None
        self.is_refreshing = False
        self.last_update_time: Optional[datetime.datetime] = None

        # Grid Configuration
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._setup_layout()
        self._setup_keyboard_shortcuts()
        
        # Start Dashboard by default
        self.show_dashboard()
        
        # Start background refresh loop
        self._start_refresh_loop()
    
    def _setup_keyboard_shortcuts(self) -> None:
        """Setup keyboard shortcuts for better UX."""
        self.bind('<F5>', lambda e: self._manual_refresh())
        self.bind('<Control-f>', lambda e: self._focus_search())
        self.bind('<Escape>', lambda e: self.search_entry.delete(0, 'end') if hasattr(self, 'search_entry') else None)

    def _setup_layout(self) -> None:
        """Setup the main layout with sidebar and content area."""
        # --- Sidebar ---
        self.sidebar = NavigationSidebar(
            self, 
            self.user_profile,
            callbacks={
                "dashboard": self.show_dashboard,
                "activity": self.show_activity_log,
                "profile": self.show_profile,
                "scan": self.show_custom_scan,
                "sandbox": self.show_sandbox,
                "gateway": self.show_security_gateway
            }
        )

        # --- Main Content Area ---
        self.main_container = ctk.CTkFrame(self, fg_color=Theme.BG_MAIN)
        self.main_container.grid(row=0, column=1, sticky="nsew", padx=20, pady=10)
        self.main_container.grid_columnconfigure(0, weight=1)

    def _clear_content(self) -> None:
        """Clear the main content area."""
        for widget in self.main_container.winfo_children():
            widget.destroy()

    # ========================== VIEWS ==========================
    
    def show_dashboard(self):
        """Display the main dashboard view with device monitoring."""
        if self.current_view == "dashboard":
            return
            
        self._clear_content()
        self.current_view = "dashboard"
        
        # Update button states with enhanced visual feedback
        if hasattr(self, 'sidebar') and isinstance(self.sidebar, NavigationSidebar):
            self.sidebar.update_selection("dashboard")
        
        # Log activity
        self.activity_log.log_activity(ActivityType.REFRESH_TRIGGERED, "Dashboard refreshed", "System")
        
        # 1. Statistics Cards Row
        self.stats_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")
        self.stats_frame.grid(row=0, column=0, sticky="ew", pady=(0, 20))
        
        self.stats_cards = {
            "total": self._create_stat_card(self.stats_frame, "Total Devices", "0", "�", 0, "#3B8ED0"),
            "usb": self._create_stat_card(self.stats_frame, "USB Devices", "0", "🔌", 1, "#27AE60"),
            "hid": self._create_stat_card(self.stats_frame, "HID Devices", "0", "      ⌨️", 2, "#F39C12"),
            "network": self._create_stat_card(self.stats_frame, "Network", "0", "🌐", 3, "#9B59B6"),
        }

        # 2. Action Bar (Search + Refresh)
        self.action_bar = ctk.CTkFrame(self.main_container, fg_color="transparent")
        self.action_bar.grid(row=1, column=0, sticky="ew", pady=(0, 15))
        
        # Search container with icon
        search_container = ctk.CTkFrame(self.action_bar, fg_color="transparent")
        search_container.pack(side="left")
        
        self.search_entry = ctk.CTkEntry(
            search_container,
            placeholder_text="🔍 Search devices by name, category, or manufacturer...",
            width=450,
            height=40,
            font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=13),
            corner_radius=10,
            border_width=2
        )
        self.search_entry.pack(side="left")
        self.search_entry.bind("<KeyRelease>", lambda e: self._on_search_changed())
        
        # Status with icon
        status_frame = ctk.CTkFrame(self.action_bar, fg_color="transparent")
        status_frame.pack(side="right", padx=(10, 0))
        
        self.refresh_btn = ctk.CTkButton(
            status_frame,
            text="🔄 Refresh",
            command=self._manual_refresh,
            width=130,
            height=40,
            font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=13, weight="bold"),
            corner_radius=10,
            fg_color=(Theme.SUCCESS, Theme.SUCCESS_Hover),
            hover_color=("#1E8449", "#196F3D")
        )
        self.refresh_btn.pack(side="right", padx=(10, 0))
        
        self.lbl_status = ctk.CTkLabel(
            status_frame,
            text="⚡ Ready",
            font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=12, weight="bold"),
            text_color=(Theme.PRIMARY, "#5CA8E0")
        )
        self.lbl_status.pack(side="right", padx=15)

        # 3. Content Body (Tabbed Tree + Details)
        self.body_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")
        self.body_frame.grid(row=2, column=0, sticky="nsew")
        self.main_container.grid_rowconfigure(2, weight=1)
        self.body_frame.grid_columnconfigure(0, weight=3) # Increased weight for tree
        self.body_frame.grid_columnconfigure(1, weight=1)

        # Tree View Panel with Tabs
        self.tree_frame = ctk.CTkFrame(
            self.body_frame,
            corner_radius=12,
            border_width=2,
            border_color=(Theme.BORDER, "#1F6AA5")
        )
        self.tree_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        
        # Create Tab View for Physical and Virtual with enhanced styling
        self.device_tabview = ctk.CTkTabview(
            self.tree_frame,
            corner_radius=10,
            segmented_button_fg_color=(Theme.SECONDARY, "#1A1A1A"),
            segmented_button_selected_color=(Theme.PRIMARY, "#1F6AA5"),
            segmented_button_selected_hover_color=(Theme.PRIMARY_Hover, "#1A5687")
        )
        self.device_tabview.pack(expand=True, fill="both", padx=8, pady=8)
        
        # Add tabs with enhanced icons
        self.device_tabview.add("🔌 Physical Devices")
        self.device_tabview.add("💻 Virtual Devices")
        
        # Configure ttk.Treeview style for dark theme with enhanced styling
        style = ttk.Style()
        style.theme_use('clam')
        style.configure("Treeview",
                       background="#2B2B2B",
                       foreground=Theme.TEXT_MAIN,
                       fieldbackground="#2B2B2B",
                       borderwidth=0,
                       rowheight=35,
                       font=(Theme.FONT_FAMILY, 11))
        style.map('Treeview', 
                 background=[('selected', Theme.PRIMARY)],
                 foreground=[('selected', 'white')])
        style.configure("Treeview.Heading",
                       background="#1F1F1F",
                       foreground=Theme.PRIMARY,
                       borderwidth=0,
                       font=(Theme.FONT_FAMILY, 11, 'bold'))
        
        # Create Treeview for Physical Devices
        physical_container = ctk.CTkFrame(
            self.device_tabview.tab("🔌 Physical Devices"),
            fg_color="transparent"
        )
        physical_container.pack(expand=True, fill="both", padx=5, pady=5)
        
        self.tree_physical = ttk.Treeview(
            physical_container, 
            show="tree", 
            selectmode="browse"
        )
        self.tree_physical.pack(expand=True, fill="both")
        self.tree_physical.bind("<<TreeviewSelect>>", self._on_device_select)
        
        # Create Treeview for Virtual Devices
        virtual_container = ctk.CTkFrame(
            self.device_tabview.tab("💻 Virtual Devices"),
            fg_color="transparent"
        )
        virtual_container.pack(expand=True, fill="both", padx=5, pady=5)
        
        self.tree_virtual = ttk.Treeview(
            virtual_container, 
            show="tree", 
            selectmode="browse"
        )
        self.tree_virtual.pack(expand=True, fill="both")
        self.tree_virtual.bind("<<TreeviewSelect>>", self._on_device_select)
        
        # Keep reference to active tree (for backward compatibility)
        self.tree = self.tree_physical

        # Details Panel
        self.details_frame = ctk.CTkScrollableFrame(
            self.body_frame, 
            fg_color=("#DBDBDB", "#2B2B2B"),
            corner_radius=12,
            border_width=2,
            border_color=("#F39C12", "#D68910")
        )
        self.details_frame.grid(row=0, column=1, sticky="nsew")
        
        # Details Header with enhanced styling
        self.details_header = ctk.CTkFrame(self.details_frame, fg_color="transparent")
        self.details_header.pack(fill="x", padx=15, pady=(15, 10))
        
        # Icon + Title
        header_content = ctk.CTkFrame(self.details_header, fg_color="transparent")
        header_content.pack(side="left")
        
        ctk.CTkLabel(
            header_content,
            text="📋",
            font=ctk.CTkFont(size=20)
        ).pack(side="left", padx=(0, 8))
        
        ctk.CTkLabel(
            header_content,
            text="Device Details",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=("#F39C12", "#D68910")
        ).pack(side="left")
        
        self.btn_copy = ctk.CTkButton(
            self.details_header,
            text="📋 Copy",
            command=self._copy_device_info,
            width=100,
            height=35,
            state="disabled",
            font=ctk.CTkFont(size=12, weight="bold"),
            corner_radius=8,
            fg_color=("#3B8ED0", "#1F6AA5"),
            hover_color=("#2E77B5", "#1A5687")
        )
        self.btn_copy.pack(side="right")
        
        # Details Fields
        self.detail_vars = {
            "Name": ctk.StringVar(),
            "Category": ctk.StringVar(),
            "Type": ctk.StringVar(),
            "Port Type": ctk.StringVar(),
            "Status": ctk.StringVar(),
            "Manufacturer": ctk.StringVar(),
            "VID": ctk.StringVar(),
            "PID": ctk.StringVar(),
            "Driver": ctk.StringVar(),
            "Path": ctk.StringVar()
        }
        
        for label_text, var in self.detail_vars.items():
            self._create_detail_field(self.details_frame, label_text, var)

        # Initial Load
        self._refresh_data()

    def _create_stat_card(self, parent, title, value, icon, col, accent_color=Theme.PRIMARY) -> ctk.StringVar:
        """Create a statistics card widget with enhanced styling."""
        card = ctk.CTkFrame(
            parent, 
            height=110,
            corner_radius=12,
            border_width=2,
            border_color=(accent_color, accent_color)
        )
        card.grid(row=0, column=col, padx=8, sticky="nsew")
        parent.grid_columnconfigure(col, weight=1)
        
        # Icon with colored background
        icon_frame = ctk.CTkFrame(
            card,
            width=50,
            height=50,
            corner_radius=25,
            fg_color=(accent_color, accent_color)
        )
        icon_frame.pack(pady=(12, 8))
        icon_frame.pack_propagate(False)
        
        ctk.CTkLabel(
            icon_frame,
            text=icon,
            font=ctk.CTkFont(size=24)
        ).pack(expand=True)
        
        # Value label
        value_var = ctk.StringVar(value=value)
        ctk.CTkLabel(
            card,
            textvariable=value_var,
            font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=28, weight="bold"),
            text_color=(accent_color, accent_color)
        ).pack(pady=2)
        
        # Title label
        ctk.CTkLabel(
            card,
            text=title,
            font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=11, weight="bold"),
            text_color="gray"
        ).pack(pady=(2, 12))
        
        return value_var

    def _create_detail_field(self, parent, label, variable) -> None:
        """Create a detail field row with enhanced styling."""
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", padx=15, pady=6)
        
        # Label with icon based on field type
        label_icons = {
            "Name": "📝",
            "Category": "📁",
            "Type": "🔧",
            "Port Type": "🔌",
            "Status": "📊",
            "Manufacturer": "🏢",
            "VID": "🆔",
            "PID": "🆔",
            "Driver": "⚙️",
            "Path": "📍"
        }
        
        label_frame = ctk.CTkFrame(row, fg_color="transparent")
        label_frame.pack(anchor="w", pady=(0, 3))
        
        icon = label_icons.get(label, "•")
        ctk.CTkLabel(
            label_frame,
            text=f"{icon} {label.upper()}",
            font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=10, weight="bold"),
            text_color=(Theme.PRIMARY, "#5CA8E0"),
            anchor="w"
        ).pack(side="left")
        
        entry = ctk.CTkEntry(
            row,
            textvariable=variable,
            state="readonly",
            font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=12),
            height=35,
            corner_radius=8,
            border_width=1
        )
        entry.pack(fill="x", pady=(2, 0))

    def show_profile(self) -> None:
        """Display the user profile management view with security credentials."""
        if self.current_view == "profile":
            return
            
        self._clear_content()
        self.current_view = "profile"
        
        # Update button states
        if hasattr(self, 'sidebar') and isinstance(self.sidebar, NavigationSidebar):
            self.sidebar.update_selection("profile")
        
        # Main container with padding
        main_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")
        main_frame.pack(fill="both", expand=True)
        
        # Header Section
        header_frame = ctk.CTkFrame(main_frame, fg_color=Theme.SECONDARY, height=120)
        header_frame.pack(fill="x", padx=0, pady=(0, 20))
        header_frame.pack_propagate(False)
        
        # Profile Icon and Name in Header
        header_content = ctk.CTkFrame(header_frame, fg_color="transparent")
        header_content.pack(side="left", padx=30, pady=20)
        
        # Circular Avatar
        avatar = ctk.CTkLabel(
            header_content,
            text="👤",
            font=ctk.CTkFont(size=40),
            width=80,
            height=80,
            fg_color=[Theme.PRIMARY, "#1F6AA5"],
            corner_radius=40
        )
        avatar.pack(side="left", padx=(0, 20))
        
        # Name and Role
        name_frame = ctk.CTkFrame(header_content, fg_color="transparent")
        name_frame.pack(side="left")
        
        ctk.CTkLabel(
            name_frame,
            text=self.user_profile.name,
            font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=24, weight="bold"),
            text_color="white"
        ).pack(anchor="w")
        
        ctk.CTkLabel(
            name_frame,
            text=self.user_profile.role,
            font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=12),
            text_color=[Theme.PRIMARY, "#1F6AA5"]
        ).pack(anchor="w")
        
        # Content Container (Two columns)
        content_frame = ctk.CTkFrame(main_frame, fg_color="transparent")
        content_frame.pack(fill="both", expand=True, padx=20)
        content_frame.grid_columnconfigure(0, weight=1)
        content_frame.grid_columnconfigure(1, weight=1)
        
        # Left Panel - Personal Information
        left_panel = ctk.CTkFrame(content_frame, fg_color=Theme.SECONDARY)
        left_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        
        # Left Panel Header
        left_header = ctk.CTkFrame(left_panel, fg_color="transparent")
        left_header.pack(fill="x", padx=20, pady=(20, 15))
        
        ctk.CTkLabel(
            left_header,
            text="👤",
            font=ctk.CTkFont(size=16)
        ).pack(side="left", padx=(0, 10))
        
        ctk.CTkLabel(
            left_header,
            text="Personal Information",
            font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=14, weight="bold")
        ).pack(side="left")
        
        # Personal Info Fields
        self.var_name = ctk.StringVar(value=self.user_profile.name)
        self.var_unique_id = ctk.StringVar(value=self.user_profile.unique_id)
        self.var_email = ctk.StringVar(value=self.user_profile.email)
        
        self._create_security_field(left_panel, "FULL NAME", self.var_name, "👤", readonly=False)
        self._create_security_field(left_panel, "UNIQUE ID", self.var_unique_id, "🔑", readonly=True)
        self._create_security_field(left_panel, "GMAIL / EMAIL", self.var_email, "📧", readonly=False)
        
        # Right Panel - Security Credentials
        right_panel = ctk.CTkFrame(content_frame, fg_color=Theme.SECONDARY)
        right_panel.grid(row=0, column=1, sticky="nsew", padx=(10, 0))
        
        # Right Panel Header
        right_header = ctk.CTkFrame(right_panel, fg_color="transparent")
        right_header.pack(fill="x", padx=20, pady=(20, 15))
        
        ctk.CTkLabel(
            right_header,
            text="🔒",
            font=ctk.CTkFont(size=16)
        ).pack(side="left", padx=(0, 10))
        
        ctk.CTkLabel(
            right_header,
            text="Security Credentials",
            font=ctk.CTkFont(size=14, weight="bold")
        ).pack(side="left")
        
        # Security Fields
        self.var_password = ctk.StringVar(value=self.user_profile.password)
        self.var_security_key = ctk.StringVar(value=self.user_profile.security_key)
        self.var_password_hash = ctk.StringVar(value=self.user_profile.get_password_hash())
        self.password_visible = False
        
        self._create_password_field(right_panel, "PASSWORD", self.var_password)
        self._create_security_field(right_panel, "SECURITY KEY", self.var_security_key, "🔑", readonly=True)
        self._create_hash_field(right_panel, "PASSWORD HASH", self.var_password_hash)
        
        # Save Button
        save_btn = ctk.CTkButton(
            main_frame,
            text="💾 Save Changes",
            command=self._save_profile,
            height=45,
            font=ctk.CTkFont(size=14, weight="bold"),
            fg_color="#27AE60",
            hover_color="#229954"
        )
        save_btn.pack(pady=(20, 0), padx=20, fill="x")
    
    def _create_security_field(self, parent, label, variable, icon="", readonly=False):
        """Create a security-styled input field."""
        container = ctk.CTkFrame(parent, fg_color="transparent")
        container.pack(fill="x", padx=20, pady=10)
        
        # Label
        ctk.CTkLabel(
            container,
            text=label,
            font=ctk.CTkFont(size=9, weight="bold"),
            text_color="gray",
            anchor="w"
        ).pack(anchor="w", pady=(0, 5))
        
        # Entry Frame with Icon
        entry_frame = ctk.CTkFrame(container, fg_color=("#3B3B3B", "#2A2A2A"), height=40)
        entry_frame.pack(fill="x")
        entry_frame.pack_propagate(False)
        
        if icon:
            ctk.CTkLabel(
                entry_frame,
                text=icon,
                font=ctk.CTkFont(size=14),
                width=30
            ).pack(side="left", padx=(10, 5))
        
        entry = ctk.CTkEntry(
            entry_frame,
            textvariable=variable,
            font=ctk.CTkFont(size=12),
            border_width=0,
            fg_color="transparent",
            state="readonly" if readonly else "normal"
        )
        entry.pack(side="left", fill="both", expand=True, padx=(5, 10))
    
    def _create_password_field(self, parent, label, variable):
        """Create a password field with show/hide toggle."""
        container = ctk.CTkFrame(parent, fg_color="transparent")
        container.pack(fill="x", padx=20, pady=10)
        
        # Label
        ctk.CTkLabel(
            container,
            text=label,
            font=ctk.CTkFont(size=9, weight="bold"),
            text_color="gray",
            anchor="w"
        ).pack(anchor="w", pady=(0, 5))
        
        # Entry Frame
        entry_frame = ctk.CTkFrame(container, fg_color=("#3B3B3B", "#2A2A2A"), height=40)
        entry_frame.pack(fill="x")
        entry_frame.pack_propagate(False)
        
        # Lock Icon
        ctk.CTkLabel(
            entry_frame,
            text="🔒",
            font=ctk.CTkFont(size=14),
            width=30
        ).pack(side="left", padx=(10, 5))
        
        # Password Entry
        self.password_entry = ctk.CTkEntry(
            entry_frame,
            textvariable=variable,
            font=ctk.CTkFont(size=12),
            border_width=0,
            fg_color="transparent",
            show="●"
        )
        self.password_entry.pack(side="left", fill="both", expand=True, padx=(5, 5))
        
        # Toggle Button
        self.eye_btn = ctk.CTkButton(
            entry_frame,
            text="👁️",
            width=30,
            height=30,
            fg_color="transparent",
            hover_color=("#4A4A4A", "#3A3A3A"),
            command=self._toggle_password_visibility
        )
        self.eye_btn.pack(side="right", padx=5)
    
    def _create_hash_field(self, parent, label, variable):
        """Create a hash display field with SHA-256 badge."""
        container = ctk.CTkFrame(parent, fg_color="transparent")
        container.pack(fill="x", padx=20, pady=10)
        
        # Label
        ctk.CTkLabel(
            container,
            text=label,
            font=ctk.CTkFont(size=9, weight="bold"),
            text_color="gray",
            anchor="w"
        ).pack(anchor="w", pady=(0, 5))
        
        # Entry Frame
        entry_frame = ctk.CTkFrame(container, fg_color=("#3B3B3B", "#2A2A2A"), height=40)
        entry_frame.pack(fill="x")
        entry_frame.pack_propagate(False)
        
        # SHA-256 Badge
        badge = ctk.CTkLabel(
            entry_frame,
            text="SHA-256",
            font=ctk.CTkFont(size=8, weight="bold"),
            text_color="white",
            fg_color=["#3B8ED0", "#1F6AA5"],
            corner_radius=3,
            padx=8,
            pady=2
        )
        badge.pack(side="left", padx=10)
        
        # Hash Display (truncated)
        hash_value = variable.get()
        display_hash = hash_value[:30] + "..." if len(hash_value) > 30 else hash_value
        
        ctk.CTkLabel(
            entry_frame,
            text=display_hash,
            font=ctk.CTkFont(size=10, family="Consolas"),
            text_color="gray",
            anchor="w"
        ).pack(side="left", fill="both", expand=True, padx=5)
    
    def _toggle_password_visibility(self):
        """Toggle password visibility."""
        self.password_visible = not self.password_visible
        if self.password_visible:
            self.password_entry.configure(show="")
            self.eye_btn.configure(text="🙈")
        else:
            self.password_entry.configure(show="●")
            self.eye_btn.configure(text="👁️")

    def _create_profile_entry(self, parent, label, variable):
        """Create a profile entry field."""
        container = ctk.CTkFrame(parent, fg_color="transparent")
        container.pack(fill="x", pady=10)
        
        ctk.CTkLabel(
            container,
            text=label,
            font=ctk.CTkFont(size=12),
            text_color="gray",
            anchor="w"
        ).pack(anchor="w")
        
        ctk.CTkEntry(
            container,
            textvariable=variable,
            height=40,
            font=ctk.CTkFont(size=13)
        ).pack(fill="x", pady=(5, 0))

    def _save_profile(self):
        """Save user profile changes."""
        try:
            self.user_profile.name = self.var_name.get()
            self.user_profile.email = self.var_email.get()
            self.user_profile.password = self.var_password.get()
            
            # Update hash display
            self.var_password_hash.set(self.user_profile.get_password_hash())
            
            self.user_profile.save()
            
            # Log activity
            self.activity_log.log_activity(ActivityType.PROFILE_UPDATED, "User profile updated", self.user_profile.name)
            
            # Update Sidebar
            if hasattr(self, 'sidebar') and isinstance(self.sidebar, NavigationSidebar):
                self.sidebar.update_user_name(self.user_profile.name)
            
            messagebox.showinfo("Success", "✅ Profile updated successfully!")
        except Exception as e:
            messagebox.showerror("Error", f"❌ Failed to save profile: {e}")
    
    def show_activity_log(self) -> None:
        """Display the system activity log view."""
        if self.current_view == "activity_log":
            return
        
        self._clear_content()
        self.current_view = "activity_log"
        
        # Update button states
        if hasattr(self, 'sidebar') and isinstance(self.sidebar, NavigationSidebar):
            self.sidebar.update_selection("activity_log")
        
        # Main container
        main_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")
        main_frame.pack(fill="both", expand=True)
        
        # Header with Statistics
        header_frame = ctk.CTkFrame(main_frame, fg_color="transparent")
        header_frame.pack(fill="x", pady=(0, 15))
        
        ctk.CTkLabel(
            header_frame,
            text="📋 System Activity Log",
            font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=24, weight="bold")
        ).pack(side="left")
        
        # Get statistics
        stats = self.activity_log.get_statistics()
        
        # Stats cards
        stats_container = ctk.CTkFrame(header_frame, fg_color="transparent")
        stats_container.pack(side="right")
        
        stats_info = [
            (f"{stats['today_activities']}", "Today", "📅"),
            (f"{stats['devices_connected_today']}", "Connected", "🟢"),
            (f"{stats['devices_disconnected_today']}", "Disconnected", "🔴"),
            (f"{stats['total_activities']}", "Total", "📊")
        ]
        
        for idx, (value, label, icon) in enumerate(stats_info):
            card = ctk.CTkFrame(stats_container, width=100, height=60)
            card.pack(side="left", padx=5)
            card.pack_propagate(False)
            
            ctk.CTkLabel(
                card,
                text=icon,
                font=ctk.CTkFont(size=16)
            ).pack(pady=(5, 0))
            
            ctk.CTkLabel(
                card,
                text=value,
                font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=18, weight="bold")
            ).pack()
            
            ctk.CTkLabel(
                card,
                text=label,
                font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=9),
                text_color="gray"
            ).pack(pady=(0, 5))
        
        # Action bar
        action_frame = ctk.CTkFrame(main_frame, fg_color="transparent")
        action_frame.pack(fill="x", pady=(0, 10))
        
        # Filter dropdown
        self.filter_var = ctk.StringVar(value="All Activities")
        filter_menu = ctk.CTkOptionMenu(
            action_frame,
            values=["All Activities", "Devices Connected", "Devices Disconnected", "System Events", "Profile Updates"],
            variable=self.filter_var,
            command=self._filter_activities,
            width=180
        )
        filter_menu.pack(side="left", padx=(0, 10))
        
        # Refresh button
        refresh_btn = ctk.CTkButton(
            action_frame,
            text="🔄 Refresh",
            command=self._refresh_activity_log,
            width=100,
            height=30
        )
        refresh_btn.pack(side="left", padx=(0, 10))
        
        # Export button
        export_btn = ctk.CTkButton(
            action_frame,
            text="📥 Export",
            command=self._export_activity_log,
            width=100,
            height=30,
            fg_color=(Theme.SUCCESS, "#229954"),
            hover_color=("#229954", "#196F3D")
        )
        export_btn.pack(side="left", padx=(0, 10))
        
        # Clear button
        clear_btn = ctk.CTkButton(
            action_frame,
            text="🗑️ Clear All",
            command=self._clear_activity_log,
            width=100,
            height=30,
            fg_color=(Theme.ERROR, "#C0392B"),
            hover_color=("#C0392B", "#962D22")
        )
        clear_btn.pack(side="left")
        
        # Activity list frame
        list_frame = ctk.CTkFrame(main_frame, fg_color=Theme.SECONDARY)
        list_frame.pack(fill="both", expand=True)
        
        # Scrollable frame for activities
        self.activity_scroll = ctk.CTkScrollableFrame(list_frame, fg_color="transparent")
        self.activity_scroll.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Load and display activities
        self._load_activities()
    
    def _load_activities(self, activity_filter: str = "All Activities") -> None:
        """Load and display activities in the log."""
        # Clear existing
        for widget in self.activity_scroll.winfo_children():
            widget.destroy()
        
        # Get activities based on filter
        if activity_filter == "Devices Connected":
            activities = self.activity_log.get_activities_by_type(ActivityType.DEVICE_CONNECTED, limit=100)
        elif activity_filter == "Devices Disconnected":
            activities = self.activity_log.get_activities_by_type(ActivityType.DEVICE_DISCONNECTED, limit=100)
        elif activity_filter == "System Events":
            system_activities = []
            for act_type in [ActivityType.SYSTEM_STARTUP, ActivityType.SYSTEM_SHUTDOWN, ActivityType.REFRESH_TRIGGERED]:
                system_activities.extend(self.activity_log.get_activities_by_type(act_type, limit=50))
            activities = sorted(system_activities, key=lambda x: x['timestamp'], reverse=True)[:100]
        elif activity_filter == "Profile Updates":
            activities = self.activity_log.get_activities_by_type(ActivityType.PROFILE_UPDATED, limit=100)
        else:
            activities = self.activity_log.get_recent_activities(limit=100)
        
        if not activities:
            ctk.CTkLabel(
                self.activity_scroll,
                text="No activities recorded yet",
                font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=14),
                text_color="gray"
            ).pack(pady=50)
            return
        
        # Display each activity
        for activity in activities:
            self._create_activity_item(activity)
    
    def _create_activity_item(self, activity: Dict) -> None:
        """Create a single activity item widget."""
        # Severity colors
        severity_colors = {
            "error": Theme.ERROR,
            "warning": Theme.WARNING,
            "success": Theme.SUCCESS,
            "info": Theme.PRIMARY
        }
        
        # Icons by type
        type_icons = {
            "device_connected": "🟢",
            "device_disconnected": "🔴",
            "device_error": "⚠️",
            "system_startup": "🚀",
            "system_shutdown": "⏹️",
            "profile_updated": "👤",
            "settings_changed": "⚙️",
            "refresh_triggered": "🔄"
        }
        
        # Container for each activity
        item_frame = ctk.CTkFrame(
            self.activity_scroll,
            fg_color=(Theme.SECONDARY, "#2A2A2A"),
            height=70
        )
        item_frame.pack(fill="x", pady=5, padx=5)
        item_frame.pack_propagate(False)
        
        # Left side - Icon and severity indicator
        left_frame = ctk.CTkFrame(item_frame, fg_color="transparent", width=60)
        left_frame.pack(side="left", fill="y", padx=(10, 5))
        left_frame.pack_propagate(False)
        
        # Severity bar
        severity_color = severity_colors.get(activity['severity'], Theme.PRIMARY)
        ctk.CTkFrame(
            left_frame,
            width=4,
            fg_color=severity_color
        ).pack(side="left", fill="y")
        
        # Icon
        icon = type_icons.get(activity['type'], "📋")
        ctk.CTkLabel(
            left_frame,
            text=icon,
            font=ctk.CTkFont(size=20)
        ).pack(side="left", padx=10)
        
        # Middle - Content
        content_frame = ctk.CTkFrame(item_frame, fg_color="transparent")
        content_frame.pack(side="left", fill="both", expand=True, padx=5)
        
        # Title row
        title_row = ctk.CTkFrame(content_frame, fg_color="transparent")
        title_row.pack(fill="x", pady=(8, 2))
        
        ctk.CTkLabel(
            title_row,
            text=activity['device_name'],
            font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=13, weight="bold"),
            anchor="w"
        ).pack(side="left")
        
        # Type badge
        ctk.CTkLabel(
            title_row,
            text=activity['type'].replace('_', ' ').title(),
            font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=9),
            text_color="white",
            fg_color=severity_color,
            corner_radius=3,
            padx=6,
            pady=2
        ).pack(side="left", padx=(10, 0))
        
        # Message
        ctk.CTkLabel(
            content_frame,
            text=activity['message'],
            font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=11),
            text_color="gray",
            anchor="w"
        ).pack(fill="x", pady=(0, 2))
        
        # Details if available
        if activity.get('details'):
            details_text = " | ".join([f"{k}: {v}" for k, v in activity['details'].items() if k != 'last_seen'])
            if details_text:
                ctk.CTkLabel(
                    content_frame,
                    text=details_text,
                    font=ctk.CTkFont(family="Consolas", size=9),
                    text_color="#666",
                    anchor="w"
                ).pack(fill="x")
        
        # Right side - Timestamp
        time_frame = ctk.CTkFrame(item_frame, fg_color="transparent", width=120)
        time_frame.pack(side="right", fill="y", padx=10)
        time_frame.pack_propagate(False)
        
        # Parse and format timestamp
        timestamp = datetime.datetime.fromisoformat(activity['timestamp'])
        time_str = timestamp.strftime("%H:%M:%S")
        date_str = timestamp.strftime("%Y-%m-%d")
        
        ctk.CTkLabel(
            time_frame,
            text=time_str,
            font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=12, weight="bold"),
            anchor="e"
        ).pack(side="top", pady=(10, 0))
        
        ctk.CTkLabel(
            time_frame,
            text=date_str,
            font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=9),
            text_color="gray",
            anchor="e"
        ).pack(side="top")
    
    def _filter_activities(self, choice):
        """Filter activities based on selection."""
        self._load_activities(choice)
    
    def _refresh_activity_log(self):
        """Refresh the activity log display."""
        self._load_activities(self.filter_var.get())
        self.activity_log.log_activity(ActivityType.REFRESH_TRIGGERED, "Activity log refreshed", "System")
    
    def _export_activity_log(self):
        """Export activity log to JSON file."""
        filepath = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            initialfile=f"activity_log_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        
        if filepath:
            if self.activity_log.export_logs(filepath):
                messagebox.showinfo("Success", f"✅ Activity log exported to:\n{filepath}")
            else:
                messagebox.showerror("Error", "❌ Failed to export activity log")
    
    def _clear_activity_log(self):
        """Clear all activity logs after confirmation."""
        result = messagebox.askyesno(
            "Confirm Clear",
            "⚠️ Are you sure you want to clear all activity logs?\nThis action cannot be undone!"
        )
        
        if result:
            self.activity_log.clear_logs()
            self.activity_log.log_activity(ActivityType.SYSTEM_STARTUP, "Activity logs cleared", "System")
            self._load_activities(self.filter_var.get())
            messagebox.showinfo("Success", "✅ Activity logs cleared")

    def _copy_device_info(self):
        """Copy selected device information to clipboard."""
        if not hasattr(self, 'detail_vars'):
            return
        
        try:
            lines = []
            for k, var in self.detail_vars.items():
                value = var.get()
                if value and value != "N/A":
                    lines.append(f"{k}: {value}")
                
            data = "\n".join(lines)
            if data.strip():
                self.clipboard_clear()
                self.clipboard_append(data)
                self.lbl_status.configure(text="✅ Copied to clipboard!", text_color="#27AE60")
                self.after(2000, lambda: self.lbl_status.configure(text="Ready", text_color="gray"))
        except Exception as e:
            messagebox.showerror("Error", f"Failed to copy: {e}")

    # ========================== LOGIC ==========================

    def _start_refresh_loop(self):
        """Background loop to refresh device data periodically."""
        if self.current_view == "dashboard":
            self._refresh_data()
        self.after(5000, self._start_refresh_loop)

    def _on_search_changed(self):
        """Handle search text changes."""
        if hasattr(self, 'tree_physical') and hasattr(self, 'tree_virtual'):
            self._refresh_data()

    def _focus_search(self):
        """Focus the search entry."""
        if hasattr(self, 'search_entry') and self.current_view == "dashboard":
            self.search_entry.focus_set()

    def _manual_refresh(self):
        """Manually trigger device refresh."""
        if not self.is_refreshing and self.current_view == "dashboard":
            self._refresh_data()

    def _refresh_data(self):
        """Refresh device data in background thread."""
        if self.current_view != "dashboard" or self.is_refreshing:
            return
        
        if not hasattr(self, 'tree_physical') or not hasattr(self, 'tree_virtual'):
            return
        
        self.is_refreshing = True
        if hasattr(self, 'lbl_status'):
            self.lbl_status.configure(text="⚡ Scanning devices...", text_color="#F39C12")
        if hasattr(self, 'refresh_btn'):
            self.refresh_btn.configure(state="disabled")
            
        threading.Thread(target=self._fetch_devices_thread, daemon=True).start()

    def _fetch_devices_thread(self):
        """Fetch devices in background thread."""
        try:
            devices = self.dm.get_all_devices()
            self.last_update_time = datetime.datetime.now()
            
            # Check for device changes (only newly connected ones)
            new_devices = self._get_new_devices(devices)
            
            # Check for device changes and log them
            self.activity_log.check_device_changes(devices)
            
            # Auto-scan if a new Storage device is connected
            self._check_and_autoscan(new_devices)

            self.after(0, lambda: self._update_tree(devices))
        except Exception as e:
            error_msg = f"Error scanning devices: {e}"
            self.activity_log.log_activity(ActivityType.DEVICE_ERROR, str(e), "System")
            self.after(0, lambda msg=error_msg: self._handle_fetch_error(msg))
        finally:
            self.is_refreshing = False
            self.after(0, self._enable_refresh_button)
            
    def _get_new_devices(self, current_devices_list):
        """Extract only newly connected devices by comparing with previous state."""
        new_devs = []
        if not hasattr(self, '_previous_device_paths'):
            self._previous_device_paths = set()
            
        current_paths = {d['path'] for d in current_devices_list}
        
        for d in current_devices_list:
            if d['path'] not in self._previous_device_paths:
                new_devs.append(d)
        
        self._previous_device_paths = current_paths
        return new_devs

    def _check_and_autoscan(self, new_devices):
        """Trigger auto-scan if a usable storage device is connected."""
        if not new_devices:
            return

        for d in new_devices:
            # Check if it's a storage device and has a mount point (drive letter)
            if d.get('category') == 'Storage' and d.get('mount_point') and d['mount_point'] != 'N/A':
                drive_letter = d['mount_point']
                # Avoid scanning C: repeatedly if it shows up
                if drive_letter.upper() == "C:": 
                    continue
                    
                self.activity_log.log_activity(ActivityType.SYSTEM_STARTUP, f"Auto-scanning new drive: {drive_letter}", "System")
                
                # We need to switch to scan view on main thread
                self.after(0, lambda path=drive_letter: self._trigger_autoscan_ui(path))
                break # Scan only one at a time to avoid chaos

    def _trigger_autoscan_ui(self, path):
        """Switch to scan view and start scanning."""
        self.show_custom_scan()
        
        # Force refresh of drive list to ensure new drive is there
        self._populate_drives()
        
        if hasattr(self, 'drive_combobox'):
            # Try to match the drive letter in the combobox values
            values = self.drive_combobox.cget("values")
            target = None
            for v in values:
                if v.startswith(str(path)):
                    target = v
                    break
            
            if target:
                self.drive_combobox.set(target)
                self.after(500, self._start_scan)

    
    def _enable_refresh_button(self):
        """Enable the refresh button safely."""
        if hasattr(self, 'refresh_btn') and self.refresh_btn.winfo_exists():
            try:
                self.refresh_btn.configure(state="normal")
            except:
                pass
    
    def _handle_fetch_error(self, error_msg):
        """Handle device fetch errors."""
        if hasattr(self, 'lbl_status') and self.lbl_status.winfo_exists():
            try:
                self.lbl_status.configure(text="❌ Scan failed", text_color="#E74C3C")
            except:
                pass
        try:
            messagebox.showerror("Scan Error", error_msg)
        except:
            pass

    def _update_tree(self, devices):
        """Update device tree with new data, separating physical and virtual devices."""
        if self.current_view != "dashboard" or not hasattr(self, 'tree_physical'):
            return

        # Helper to capture state
        def get_tree_state(tree):
            state = {
                "selected": None, # dict or string
                "expanded": set(), # set of category names
                "scroll_pos": tree.yview() # Capture scroll position (top, bottom)
            }
            
            # Capture Expanded Categories
            for child in tree.get_children():
                if tree.item(child, 'open'):
                    # Check for new deterministic IID (cat_...) or fallback to parsing
                    iid = child
                    if iid.startswith("cat_"):
                        state["expanded"].add(iid[4:]) # remove "cat_"
                    else:
                        # Fallback for initial state text parsing
                        text = tree.item(child, "text") 
                        try:
                            # Extract category name from " 🔌 USB (N)"
                            parts = text.split(" (")[0].strip().split(" ")
                            if len(parts) >= 1:
                                cat_guess = parts[-1]
                                if cat_guess:
                                    state["expanded"].add(cat_guess)
                        except:
                            pass

            # Capture Selection
            selection = tree.selection()
            if selection:
                iid = selection[0]
                if iid in self.current_devices:
                    state["selected"] = {"type": "device", "path": self.current_devices[iid].get('path')}
                elif iid.startswith("cat_"):
                    state["selected"] = {"type": "category", "cat": iid[4:]}
                else:
                    # Fallback for old category IID
                    try:
                        text = tree.item(iid, "text")
                        parts = text.split(" (")[0].strip().split(" ")
                        if len(parts) >= 1:
                            cat_guess = parts[-1]
                            state["selected"] = {"type": "category", "cat": cat_guess}
                    except:
                        pass
            return state

        phys_state = get_tree_state(self.tree_physical)
        virt_state = get_tree_state(self.tree_virtual)

        # Filter
        search_query = ""
        if hasattr(self, 'search_entry'):
            search_query = self.search_entry.get().lower()
            if search_query:
                devices = [d for d in devices if search_query in d['name'].lower() 
                           or search_query in str(d.get('manufacturer', '')).lower()
                           or search_query in d['category'].lower()]

        # Separate devices by port type
        physical_devices = [d for d in devices if d.get('port_type', 'Physical') == 'Physical']
        virtual_devices = [d for d in devices if d.get('port_type', 'Physical') == 'Virtual']

        # Update Statistics (combined)
        self._update_statistics(devices)

        # Clear both trees
        self.tree_physical.delete(*self.tree_physical.get_children())
        self.tree_virtual.delete(*self.tree_virtual.get_children())
        self.current_devices = {}
        
        # Update Physical Devices Tab
        self._populate_tree(self.tree_physical, physical_devices, phys_state, search_query)
        if phys_state["scroll_pos"]:
            try:
                self.tree_physical.yview_moveto(phys_state["scroll_pos"][0])
            except:
                pass
        
        # Update Virtual Devices Tab
        self._populate_tree(self.tree_virtual, virtual_devices, virt_state, search_query)
        if virt_state["scroll_pos"]:
            try:
                self.tree_virtual.yview_moveto(virt_state["scroll_pos"][0])
            except:
                pass

        # Update status
        if hasattr(self, 'lbl_status') and self.last_update_time:
            time_str = self.last_update_time.strftime("%H:%M:%S")
            phys_count = len(physical_devices)
            virt_count = len(virtual_devices)
            self.lbl_status.configure(
                text=f"✅ Updated at {time_str} | 🔌{phys_count} Physical | 💻{virt_count} Virtual", 
                text_color="#27AE60"
            )
    
    def _populate_tree(self, tree, devices, tree_state, search_query):
        """Populate a tree view with devices with persistent selection."""
        if not devices:
            tree.insert("", "end", text="  ℹ️ No devices found")
            return
        
        categories = {}
        for d in devices:
            cat = d['category']
            if cat not in categories:
                categories[cat] = []
            categories[cat].append(d)
        
        # Category icons mapping
        category_icons = {
            "USB": "🔌",
            "USB Port": "🔌",
            "HID": "⌨️",
            "Keyboard": "⌨️",
            "Mouse": "🖱️",
            "Network": "🌐",
            "Ethernet": "🔗",
            "Wi-Fi": "📶",
            "Storage": "💾",
            "Bluetooth": "📡",
            "Display": "🖥️",
            "HDMI": "🖥️"
        }
        
        # Insert by categories
        for cat in sorted(categories.keys()):
            dev_list = categories[cat]
            if not dev_list:
                continue

            # Deterministic IID for category
            cat_iid = f"cat_{cat}"

            is_open = bool(search_query) or cat in tree_state["expanded"]
            cat_icon = category_icons.get(cat, "📁")
            
            # Avoid duplicate insertion if somehow called incorrectly, though we cleared tree
            if not tree.exists(cat_iid):
                tree.insert("", "end", iid=cat_iid, text=f"{cat_icon} {cat} ({len(dev_list)})", open=is_open)
            
            # Check for category selection restoration
            sel_state = tree_state.get("selected")
            if sel_state and sel_state["type"] == "category" and sel_state["cat"] == cat:
                tree.selection_set(cat_iid)
                tree.see(cat_iid)
            
            for d in dev_list:
                status_str = str(d['status']).lower()
                if "ok" in status_str or "connected" in status_str:
                    status_icon = "✅"
                elif "disconnected" in status_str or "error" in status_str:
                    status_icon = "❌"
                else:
                    status_icon = "⚠️"
                    
                display_text = f"{status_icon} {d['name'].strip()}"
                child_id = tree.insert(cat_iid, "end", text=display_text)
                self.current_devices[child_id] = d
                
                # Restore device selection (check path)
                if sel_state and sel_state["type"] == "device" and d.get('path') == sel_state["path"]:
                    tree.selection_set(child_id)
                    tree.see(child_id)
    
    def _update_statistics(self, devices):
        """Update statistics cards with device counts."""
        if not hasattr(self, 'stats_cards'):
            return
            
        total = len(devices)
        usb_count = len([d for d in devices if d['category'] == 'USB'])
        hid_count = len([d for d in devices if d['category'] in ['HID', 'Keyboard', 'Mouse']])
        network_count = len([d for d in devices if d['category'] == 'Network'])
        
        self.stats_cards['total'].set(str(total))
        self.stats_cards['usb'].set(str(usb_count))
        self.stats_cards['hid'].set(str(hid_count))
        self.stats_cards['network'].set(str(network_count))

    def _on_device_select(self, event):
        """Handle device selection in tree view."""
        # Get the tree widget that triggered the event
        tree = event.widget
        selection = tree.selection()
        
        if not selection:
            self.btn_copy.configure(state="disabled")
            return
        
        iid = selection[0]
        if iid in self.current_devices:
            d = self.current_devices[iid]
            self.detail_vars["Name"].set(d.get("name", "N/A"))
            self.detail_vars["Category"].set(d.get("category", "N/A"))
            self.detail_vars["Type"].set(d.get("type", "N/A"))
            self.detail_vars["Port Type"].set(d.get("port_type", "N/A"))
            self.detail_vars["Status"].set(d.get("status", "N/A"))
            self.detail_vars["Manufacturer"].set(d.get("manufacturer", "N/A"))
            self.detail_vars["VID"].set(d.get("vid", "N/A"))
            self.detail_vars["PID"].set(d.get("pid", "N/A"))
            self.detail_vars["Driver"].set(d.get("driver", "N/A"))
            self.detail_vars["Path"].set(d.get("path", "N/A"))
            
            self.btn_copy.configure(state="normal")
        else:
            for var in self.detail_vars.values():
                var.set("")
            self.btn_copy.configure(state="disabled")

    def show_custom_scan(self):
        """Display the custom USB scan view."""
        if self.current_view == "scan":
            return
            
        self._clear_content()
        self.current_view = "scan"
        
        self.sidebar.update_selection("scan")
        self.activity_log.log_activity(ActivityType.REFRESH_TRIGGERED, "Accessed Custom Scan", "System")
        
        # --- Header ---
        header_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")
        header_frame.pack(fill="x", pady=(0, 20))
        
        # Icon for the page (User asked for icon)
        ctk.CTkLabel(header_frame, text="💾", font=ctk.CTkFont(size=28)).pack(side="left", padx=(0, 10))
        
        ctk.CTkLabel(
            header_frame, 
            text="USB Drive Scan", 
            font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=24, weight="bold")
        ).pack(side="left")

        # --- Scan Controls ---
        controls_frame = ctk.CTkFrame(self.main_container, fg_color=Theme.BG_SIDEBAR, corner_radius=10)
        controls_frame.pack(fill="x", pady=(0, 20), ipady=10)
        
        ctk.CTkLabel(
            controls_frame, 
            text="Select Drive:", 
            font=ctk.CTkFont(size=14)
        ).pack(side="left", padx=20)
        
        self.drive_combobox = ctk.CTkComboBox(
            controls_frame,
            width=350,
            values=["Scanning for devices..."],
            command=self._on_drive_select
        )
        self.drive_combobox.pack(side="left", padx=10)
        
        self.btn_refresh_drives = ctk.CTkButton(
            controls_frame,
            text="🔄",
            width=40,
            command=self._populate_drives,
            fg_color=Theme.SECONDARY,
            hover_color=Theme.SECONDARY_Hover
        )
        self.btn_refresh_drives.pack(side="left", padx=5)

        self.btn_browse = ctk.CTkButton(
            controls_frame,
            text="📂 Browse...",
            width=100,
            command=self._browse_folder,
            fg_color=Theme.SECONDARY,
            hover_color=Theme.SECONDARY_Hover
        )
        self.btn_browse.pack(side="left", padx=5)
        
        self.btn_scan = ctk.CTkButton(
            controls_frame,
            text="🚀 Start Scan",
            width=120,
            command=self._start_scan,
            font=ctk.CTkFont(weight="bold")
        )
        self.btn_scan.pack(side="left", padx=20)

        # --- Results Area ---
        self.results_frame = ctk.CTkScrollableFrame(self.main_container, fg_color="transparent")
        self.results_frame.pack(fill="both", expand=True)

        # Auto-scan for drives
        self.after(100, self._populate_drives)

    def _populate_drives(self):
        """Scan for USB drives and populate the dropdown."""
        try:
            devices = self.dm.get_all_devices()
            drive_options = []
            
            for d in devices:
                # Check for Storage devices that are mounted
                if d.get('category') == 'Storage' and d.get('mount_point') and d.get('mount_point') != 'N/A':
                    # Filter for USB if possible, or show all removable
                    is_usb = 'USB' in str(d.get('interface_type', '')).upper()
                    
                    # Format: "E: - Name (USB)"
                    label = f"{d['mount_point']} - {d['name']}"
                    if is_usb:
                        label += " (USB)"
                    else:
                        label += f" ({d.get('interface_type', 'Unknown')})"
                        
                    drive_options.append(label)

            if not drive_options:
                drive_options = ["No USB Drives Found"]
            
            self.drive_combobox.configure(values=drive_options)
            self.drive_combobox.set(drive_options[0])
            
        except Exception as e:
            print(f"Error populating drives: {e}")
            self.drive_combobox.configure(values=["Error scanning drives"])

    def _browse_folder(self):
        folder = filedialog.askdirectory()
        if folder:
            # Add to combobox values temporarily or just set it
            current_values = list(self.drive_combobox.cget("values"))
            if folder not in current_values:
                current_values.append(folder)
                self.drive_combobox.configure(values=current_values)
            self.drive_combobox.set(folder)

    def _on_drive_select(self, choice):
        pass

    def _start_scan(self):
        selection = self.drive_combobox.get()
        if not selection or selection == "No USB Drives Found" or selection == "Scanning for devices..." or selection == "Error scanning drives":
            messagebox.showwarning("Input Required", "Please select a valid drive or path.")
            return

        # Extract path
        path = selection
        # Handle "E: - Name" format
        if " - " in selection:
             parts = selection.split(" - ")
             # Check if first part is like "E:"
             if len(parts) > 0 and len(parts[0]) == 2 and parts[0][1] == ':':
                 path = parts[0] + "\\"
        
        # If user browsed a folder, the path is already full path (e.g. "D:/Backups")
        
        # Clear previous results
        for widget in self.results_frame.winfo_children():
            widget.destroy()
            
        # Loading indicator
        loading_lbl = ctk.CTkLabel(self.results_frame, text="⏳ Scanning... Please wait.", font=ctk.CTkFont(size=16))
        loading_lbl.pack(pady=50)
        
        # Run in thread
        threading.Thread(target=self._run_scan_thread, args=(path,), daemon=True).start()

    def _run_scan_thread(self, path):
        try:
            from src.usb_analytics import USBAnalytics
            analytics = USBAnalytics()
            results = analytics.analyze_path(path)
            
            self.after(0, lambda: self._display_scan_results(results))
        except Exception as e:
            self.after(0, lambda: messagebox.showerror("Scan Error", str(e)))

    def _display_scan_results(self, results):
        """Render the scan results key-value style."""
        for widget in self.results_frame.winfo_children():
            widget.destroy()

        if "error" in results:
            ctk.CTkLabel(self.results_frame, text=f"❌ {results['error']}", text_color=Theme.Error).pack(pady=20)
            return

        # Summary Section
        summary_frame = ctk.CTkFrame(self.results_frame, fg_color=Theme.BG_SIDEBAR)
        summary_frame.pack(fill="x", pady=(0, 20), ipady=10)
        
        s = results["summary"]
        ctk.CTkLabel(summary_frame, text="📊 Scan Summary", font=ctk.CTkFont(size=16, weight="bold")).pack(pady=(10,5))
        
        info_text = f"Total Files: {s['total_files']}  |  Total Size: {s['total_size_gb']} GB"
        ctk.CTkLabel(summary_frame, text=info_text, font=ctk.CTkFont(size=14)).pack(pady=5)

        # Details Grid
        details_container = ctk.CTkFrame(self.results_frame, fg_color="transparent")
        details_container.pack(fill="both", expand=True)
        details_container.grid_columnconfigure(0, weight=1)
        details_container.grid_columnconfigure(1, weight=1)
        
        row = 0
        col = 0
        
        for cat, data in results["details"].items():
            if data['total_count'] == 0:
                continue
                
            card = ctk.CTkFrame(details_container, fg_color=Theme.BG_SIDEBAR)
            card.grid(row=row, column=col, sticky="nsew", padx=10, pady=10)
            
            # Category Header
            header = ctk.CTkFrame(card, fg_color="transparent")
            header.pack(fill="x", padx=10, pady=5)
            
            ctk.CTkLabel(header, text=cat, font=ctk.CTkFont(size=16, weight="bold")).pack(side="left")
            ctk.CTkLabel(header, text=f"{data['total_count']} files ({data['total_size_mb']} MB)", 
                         text_color="gray").pack(side="right")
            
            # File Types List
            types_text = ""
            sorted_types = list(data["file_types"].items())[:8] # Show top 8
            
            for ext, count in sorted_types:
                clean_ext = ext.lstrip('.') if ext else "unknown"
                types_text += f"{clean_ext}: {count}   "
            
            if len(data["file_types"]) > 8:
                types_text += "..."

            ctk.CTkLabel(card, text=types_text, wraplength=400, justify="left").pack(padx=10, pady=(0, 10), fill="x")

            col += 1
            if col > 1:
                col = 0
                row += 1

    def show_sandbox(self):
        """Display the sandbox security view."""
        if self.current_view == "sandbox":
            return
            
        self._clear_content()
        self.current_view = "sandbox"
        
        if hasattr(self, 'sidebar') and isinstance(self.sidebar, NavigationSidebar):
            self.sidebar.update_selection("sandbox")
        
        # Header
        header_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")
        header_frame.pack(fill="x", pady=(0, 20))
        
        ctk.CTkLabel(header_frame, text="🔒", font=ctk.CTkFont(size=28)).pack(side="left", padx=(0, 10))
        ctk.CTkLabel(
            header_frame, 
            text="Sandbox Security", 
            font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=24, weight="bold")
        ).pack(side="left")
        
        # Status indicator
        self.sandbox_status_label = ctk.CTkLabel(
            header_frame,
            text="⚫ Inactive",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="gray"
        )
        self.sandbox_status_label.pack(side="right", padx=20)
        
        # Control Panel
        control_frame = ctk.CTkFrame(self.main_container, fg_color=Theme.SECONDARY)
        control_frame.pack(fill="x", pady=(0, 20), ipady=15)
        
        ctk.CTkLabel(
            control_frame,
            text="Port Configuration",
            font=ctk.CTkFont(size=16, weight="bold")
        ).pack(pady=(10, 15))
        
        # Port entry
        port_container = ctk.CTkFrame(control_frame, fg_color="transparent")
        port_container.pack(pady=10)
        
        ctk.CTkLabel(port_container, text="Port:", font=ctk.CTkFont(size=14)).pack(side="left", padx=10)
        self.port_entry = ctk.CTkEntry(port_container, width=100, placeholder_text="8080")
        self.port_entry.pack(side="left", padx=5)
        
        # Control buttons
        btn_container = ctk.CTkFrame(control_frame, fg_color="transparent")
        btn_container.pack(pady=10)
        
        self.btn_start_sandbox = ctk.CTkButton(
            btn_container,
            text="🚀 Start Sandbox",
            command=self._start_sandbox,
            width=150,
            fg_color=Theme.SUCCESS,
            hover_color="#229954"
        )
        self.btn_start_sandbox.pack(side="left", padx=5)
        
        self.btn_stop_sandbox = ctk.CTkButton(
            btn_container,
            text="⏹️ Stop Sandbox",
            command=self._stop_sandbox,
            width=150,
            state="disabled",
            fg_color=Theme.ERROR,
            hover_color="#C0392B"
        )
        self.btn_stop_sandbox.pack(side="left", padx=5)
        
        # Statistics
        stats_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")
        stats_frame.pack(fill="x", pady=(0, 20))
        
        self.sandbox_stats = {
            "channels": self._create_stat_card(stats_frame, "Active Channels", "0", "🔌", 0, "#3B8ED0"),
            "transfers": self._create_stat_card(stats_frame, "Total Transfers", "0", "📊", 1, "#27AE60"),
            "blocked": self._create_stat_card(stats_frame, "Blocked", "0", "🚫", 2, "#E74C3C"),
            "allowed": self._create_stat_card(stats_frame, "Allowed", "0", "✅", 3, "#27AE60")
        }
        
        # Transfer Log
        log_frame = ctk.CTkFrame(self.main_container, fg_color=Theme.SECONDARY)
        log_frame.pack(fill="both", expand=True)
        
        log_header = ctk.CTkFrame(log_frame, fg_color="transparent")
        log_header.pack(fill="x", padx=15, pady=10)
        
        ctk.CTkLabel(
            log_header,
            text="📋 Transfer Log",
            font=ctk.CTkFont(size=16, weight="bold")
        ).pack(side="left")
        
        ctk.CTkButton(
            log_header,
            text="🔄 Refresh",
            command=self._refresh_sandbox_logs,
            width=100,
            height=30
        ).pack(side="right")
        
        self.sandbox_log_scroll = ctk.CTkScrollableFrame(log_frame, fg_color="transparent")
        self.sandbox_log_scroll.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        
        self._refresh_sandbox_logs()
    
    def _start_sandbox(self):
        """Start the sandbox security layer."""
        try:
            port_text = self.port_entry.get()
            if not port_text:
                messagebox.showwarning("Input Required", "Please enter a port number")
                return
            
            port = int(port_text)
            if port < 1024 or port > 65535:
                messagebox.showwarning("Invalid Port", "Port must be between 1024 and 65535")
                return
            
            # Create and start channel
            channel = self.sandbox_manager.create_channel(port, self._validate_transfer)
            channel.start()
            
            # Start USB interceptor
            if not self.usb_interceptor:
                self.usb_interceptor = USBInterceptor(channel)
                self.usb_interceptor.start_monitoring()
            
            self.sandbox_status_label.configure(text="🟢 Active", text_color=Theme.SUCCESS)
            self.btn_start_sandbox.configure(state="disabled")
            self.btn_stop_sandbox.configure(state="normal")
            
            self._update_sandbox_stats()
            self.activity_log.log_activity(ActivityType.SYSTEM_STARTUP, f"Sandbox started on port {port}", "System")
            
            messagebox.showinfo("Success", f"✅ Sandbox started on port {port}")
        except ValueError:
            messagebox.showerror("Error", "Invalid port number")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to start sandbox: {e}")
    
    def _stop_sandbox(self):
        """Stop the sandbox security layer."""
        try:
            self.sandbox_manager.stop_all()
            if self.usb_interceptor:
                self.usb_interceptor.stop()
            
            self.sandbox_status_label.configure(text="⚫ Inactive", text_color="gray")
            self.btn_start_sandbox.configure(state="normal")
            self.btn_stop_sandbox.configure(state="disabled")
            
            self.activity_log.log_activity(ActivityType.SYSTEM_SHUTDOWN, "Sandbox stopped", "System")
            messagebox.showinfo("Success", "✅ Sandbox stopped")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to stop sandbox: {e}")
    
    def _validate_transfer(self, data: bytes, addr: tuple) -> bool:
        """Validate if a transfer should be allowed."""
        # Basic validation - can be extended
        if len(data) > 10 * 1024 * 1024:  # Block transfers > 10MB
            return False
        return True
    
    def _update_sandbox_stats(self):
        """Update sandbox statistics."""
        if self.current_view != "sandbox":
            return
        
        all_logs = self.sandbox_manager.get_all_logs()
        total_transfers = sum(len(logs) for logs in all_logs.values())
        blocked = sum(1 for logs in all_logs.values() for log in logs if not log.allowed)
        allowed = total_transfers - blocked
        
        self.sandbox_stats["channels"].set(str(len(self.sandbox_manager.channels)))
        self.sandbox_stats["transfers"].set(str(total_transfers))
        self.sandbox_stats["blocked"].set(str(blocked))
        self.sandbox_stats["allowed"].set(str(allowed))
    
    def _refresh_sandbox_logs(self):
        """Refresh the sandbox transfer logs."""
        for widget in self.sandbox_log_scroll.winfo_children():
            widget.destroy()
        
        all_logs = self.sandbox_manager.get_all_logs()
        
        if not any(all_logs.values()):
            ctk.CTkLabel(
                self.sandbox_log_scroll,
                text="No transfers logged yet",
                font=ctk.CTkFont(size=14),
                text_color="gray"
            ).pack(pady=50)
            return
        
        for port, logs in all_logs.items():
            for log in reversed(logs[-50:]):  # Show last 50
                self._create_transfer_log_item(log, port)
        
        self._update_sandbox_stats()
    
    def _create_transfer_log_item(self, log, port):
        """Create a transfer log item widget."""
        item_frame = ctk.CTkFrame(
            self.sandbox_log_scroll,
            fg_color=("#E8E8E8", "#2A2A2A"),
            height=60
        )
        item_frame.pack(fill="x", pady=3, padx=5)
        item_frame.pack_propagate(False)
        
        # Status indicator
        status_color = Theme.SUCCESS if log.allowed else Theme.ERROR
        status_icon = "✅" if log.allowed else "🚫"
        
        left_frame = ctk.CTkFrame(item_frame, fg_color="transparent", width=60)
        left_frame.pack(side="left", fill="y", padx=10)
        left_frame.pack_propagate(False)
        
        ctk.CTkLabel(
            left_frame,
            text=status_icon,
            font=ctk.CTkFont(size=20)
        ).pack(expand=True)
        
        # Content
        content_frame = ctk.CTkFrame(item_frame, fg_color="transparent")
        content_frame.pack(side="left", fill="both", expand=True, padx=5)
        
        # Source -> Destination
        route_text = f"{log.source} → Port {port}"
        ctk.CTkLabel(
            content_frame,
            text=route_text,
            font=ctk.CTkFont(size=12, weight="bold"),
            anchor="w"
        ).pack(fill="x", pady=(8, 2))
        
        # Details
        details_text = f"Size: {log.size} bytes | Hash: {log.data_hash[:16]}..."
        ctk.CTkLabel(
            content_frame,
            text=details_text,
            font=ctk.CTkFont(family="Consolas", size=10),
            text_color="gray",
            anchor="w"
        ).pack(fill="x")
        
        # Timestamp
        time_frame = ctk.CTkFrame(item_frame, fg_color="transparent", width=100)
        time_frame.pack(side="right", fill="y", padx=10)
        time_frame.pack_propagate(False)
        
        time_str = log.timestamp.strftime("%H:%M:%S")
        ctk.CTkLabel(
            time_frame,
            text=time_str,
            font=ctk.CTkFont(size=11),
            anchor="e"
        ).pack(expand=True)

    # ========================== SECURITY GATEWAY VIEW ==========================

    def show_security_gateway(self):
        """Display the USB Security Gateway — 6-stage threat analysis pipeline."""
        if self.current_view == "gateway":
            return

        self._clear_content()
        self.current_view = "gateway"

        if hasattr(self, 'sidebar') and isinstance(self.sidebar, NavigationSidebar):
            self.sidebar.update_selection("gateway")

        self.activity_log.log_activity(ActivityType.REFRESH_TRIGGERED, "Accessed Security Gateway", "System")

        # Header with pipeline indicator
        header_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")
        header_frame.pack(fill="x", pady=(0, 10))

        ctk.CTkLabel(header_frame, text="🛡️", font=ctk.CTkFont(size=28)).pack(side="left", padx=(0, 10))
        ctk.CTkLabel(
            header_frame,
            text="USB Security Gateway",
            font=ctk.CTkFont(family=Theme.FONT_FAMILY, size=24, weight="bold")
        ).pack(side="left")

        # USB storage status
        usb_status = get_usb_storage_status()
        status_color = Theme.SUCCESS if usb_status == "Enabled" else Theme.ERROR if usb_status == "Disabled" else "gray"
        self.gw_usb_status_label = ctk.CTkLabel(
            header_frame,
            text=f"USB Storage: {usb_status}",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=status_color
        )
        self.gw_usb_status_label.pack(side="right", padx=20)

        # Pipeline Visualization (6 stages)
        pipeline_frame = ctk.CTkFrame(self.main_container, fg_color=("#1a1a1a", "#0d1117"), corner_radius=10)
        pipeline_frame.pack(fill="x", pady=(0, 12), ipady=8)

        ctk.CTkLabel(
            pipeline_frame,
            text="// SECURITY PIPELINE",
            font=ctk.CTkFont(family="Consolas", size=10),
            text_color="gray"
        ).pack(anchor="w", padx=15, pady=(8, 4))

        pipe_container = ctk.CTkFrame(pipeline_frame, fg_color="transparent")
        pipe_container.pack(fill="x", padx=15, pady=(0, 8))

        stages = [
            ("01", "Port\nLockdown", "#3B8ED0"),
            ("02", "AI Sandbox\nAnalysis", "#00d4ff"),
            ("03", "Threat\nReport", "#F39C12"),
            ("04", "User\nDecision", "#9B59B6"),
            ("05", "Key\nVerify", "#E67E22"),
            ("06", "Controlled\nAccess", "#27AE60")
        ]

        self.gw_pipeline_labels = {}
        for i, (num, name, color) in enumerate(stages):
            pipe_container.grid_columnconfigure(i, weight=1)
            stage_frame = ctk.CTkFrame(pipe_container, fg_color=("#2B2B2B", "#111820"),
                                       corner_radius=6, border_width=1, border_color=("#3B3B3B", "#1e2d3d"))
            stage_frame.grid(row=0, column=i, padx=3, sticky="nsew")

            ctk.CTkLabel(
                stage_frame, text=num,
                font=ctk.CTkFont(family="Consolas", size=9),
                text_color=color
            ).pack(pady=(6, 0))

            lbl = ctk.CTkLabel(
                stage_frame, text=name,
                font=ctk.CTkFont(size=10, weight="bold"),
                text_color="white"
            )
            lbl.pack(pady=(2, 6))
            self.gw_pipeline_labels[num] = (stage_frame, color)

        # Stats Row
        gw_stats_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")
        gw_stats_frame.pack(fill="x", pady=(0, 12))

        self.gw_stats = {
            "scanned": self._create_stat_card(gw_stats_frame, "Files Scanned", "0", "📂", 0, "#3B8ED0"),
            "safe": self._create_stat_card(gw_stats_frame, "Safe", "0", "🟢", 1, "#27AE60"),
            "suspicious": self._create_stat_card(gw_stats_frame, "Suspicious", "0", "🟡", 2, "#F39C12"),
            "dangerous": self._create_stat_card(gw_stats_frame, "Dangerous", "0", "🔴", 3, "#E74C3C"),
        }

        # Scan Controls
        controls_frame = ctk.CTkFrame(self.main_container, fg_color=Theme.SECONDARY, corner_radius=10)
        controls_frame.pack(fill="x", pady=(0, 12), ipady=8)

        controls_inner = ctk.CTkFrame(controls_frame, fg_color="transparent")
        controls_inner.pack(pady=10)

        ctk.CTkLabel(controls_inner, text="Target Drive:", font=ctk.CTkFont(size=13)).pack(side="left", padx=(10, 5))

        self.gw_drive_combo = ctk.CTkComboBox(
            controls_inner, width=300,
            values=["Scanning for drives..."],
        )
        self.gw_drive_combo.pack(side="left", padx=5)

        ctk.CTkButton(
            controls_inner, text="🔄", width=40,
            command=self._gw_populate_drives,
            fg_color=Theme.SECONDARY, hover_color=Theme.SECONDARY_Hover
        ).pack(side="left", padx=3)

        self.gw_scan_btn = ctk.CTkButton(
            controls_inner, text="🔍 Scan & Analyze",
            command=self._gw_start_scan,
            width=160,
            font=ctk.CTkFont(weight="bold"),
            fg_color="#00d4ff", hover_color="#0099cc",
            text_color="black"
        )
        self.gw_scan_btn.pack(side="left", padx=(15, 5))

        # Progress bar (hidden initially)
        self.gw_progress_frame = ctk.CTkFrame(self.main_container, fg_color="transparent", height=30)
        self.gw_progress_frame.pack(fill="x", pady=(0, 5))
        self.gw_progress_frame.pack_propagate(False)

        self.gw_progress_bar = ctk.CTkProgressBar(self.gw_progress_frame, height=6)
        self.gw_progress_bar.pack(fill="x", padx=10, pady=(0, 2))
        self.gw_progress_bar.set(0)

        self.gw_progress_label = ctk.CTkLabel(
            self.gw_progress_frame, text="",
            font=ctk.CTkFont(family="Consolas", size=10), text_color="gray"
        )
        self.gw_progress_label.pack(anchor="w", padx=10)

        # Results Area (scrollable)
        self.gw_results_scroll = ctk.CTkScrollableFrame(self.main_container, fg_color="transparent")
        self.gw_results_scroll.pack(fill="both", expand=True)

        # If we have previous results, show them
        if self.gateway_scan_results and self.gateway_scan_summary:
            self._gw_display_results(self.gateway_scan_results, self.gateway_scan_summary)
        else:
            self._gw_show_welcome()

        # Populate drives
        self.after(100, self._gw_populate_drives)

    def _gw_show_welcome(self):
        """Show welcome/instructions in the gateway results area."""
        for w in self.gw_results_scroll.winfo_children():
            w.destroy()

        welcome_frame = ctk.CTkFrame(self.gw_results_scroll, fg_color=("#1a1a1a", "#0d1117"), corner_radius=12)
        welcome_frame.pack(fill="x", padx=10, pady=20)

        ctk.CTkLabel(
            welcome_frame, text="🛡️ USB Security Gateway",
            font=ctk.CTkFont(size=20, weight="bold"), text_color="#00d4ff"
        ).pack(pady=(20, 5))

        ctk.CTkLabel(
            welcome_frame,
            text="Select a USB drive and click 'Scan & Analyze' to run the\n"
                 "6-stage security pipeline: Port Lockdown → AI Analysis →\n"
                 "Threat Classification → User Decision → Key Verify → Controlled Access",
            font=ctk.CTkFont(size=13), text_color="gray", justify="center"
        ).pack(pady=(5, 15))

        # Show recent reports if any
        reports = get_saved_reports()
        if reports:
            ctk.CTkLabel(
                welcome_frame, text="📋 Recent Scan Reports",
                font=ctk.CTkFont(size=14, weight="bold")
            ).pack(pady=(15, 5))

            for report in reports[:5]:
                ts = report.get("timestamp", "Unknown")
                decision = report.get("decision", "N/A")
                overall = report.get("summary", {}).get("overall", "N/A")
                total = report.get("summary", {}).get("total", 0)
                colors = {"SAFE": "#27AE60", "SUSPICIOUS": "#F39C12", "DANGEROUS": "#E74C3C"}

                report_row = ctk.CTkFrame(welcome_frame, fg_color=("#2B2B2B", "#1a1a2e"), corner_radius=6)
                report_row.pack(fill="x", padx=15, pady=3)

                ctk.CTkLabel(
                    report_row, text=f"📄 {ts}  |  {total} files  |  {overall}  |  Decision: {decision}",
                    font=ctk.CTkFont(family="Consolas", size=11),
                    text_color=colors.get(overall, "gray")
                ).pack(padx=10, pady=6, anchor="w")

            ctk.CTkFrame(welcome_frame, height=10, fg_color="transparent").pack()

    def _gw_populate_drives(self):
        """Populate the drive dropdown with available USB/removable drives."""
        try:
            devices = self.dm.get_all_devices()
            drive_options = []

            for d in devices:
                if d.get('category') == 'Storage' and d.get('mount_point') and d.get('mount_point') != 'N/A':
                    is_usb = 'USB' in str(d.get('interface_type', '')).upper()
                    label = f"{d['mount_point']} - {d['name']}"
                    if is_usb:
                        label += " (USB)"
                    else:
                        label += f" ({d.get('interface_type', 'Unknown')})"
                    drive_options.append(label)

            if not drive_options:
                drive_options = ["No Removable Drives Found"]

            self.gw_drive_combo.configure(values=drive_options)
            self.gw_drive_combo.set(drive_options[0])
        except Exception as e:
            logger.error(f"Error populating drives: {e}")
            self.gw_drive_combo.configure(values=["Error scanning drives"])

    def _gw_start_scan(self):
        """Launch the 6-stage security scan pipeline."""
        selection = self.gw_drive_combo.get()
        if not selection or selection in ("No Removable Drives Found", "Scanning for drives...", "Error scanning drives"):
            messagebox.showwarning("No Drive Selected", "Please select a valid drive to scan.")
            return

        # Extract drive path
        path = selection
        if " - " in selection:
            parts = selection.split(" - ")
            if len(parts) > 0 and len(parts[0]) == 2 and parts[0][1] == ':':
                path = parts[0] + "\\"

        # Disable scan button during scan
        self.gw_scan_btn.configure(state="disabled", text="⏳ Scanning...")
        self.gw_progress_bar.set(0)
        self.gw_progress_label.configure(text="Initializing scan pipeline...")

        # Clear results
        for w in self.gw_results_scroll.winfo_children():
            w.destroy()

        # Run scan in background thread
        threading.Thread(target=self._gw_scan_thread, args=(path,), daemon=True).start()

    def _gw_scan_thread(self, drive_path: str):
        """Background thread running the full 6-stage scan pipeline."""
        try:
            # Stage 1: Port Lockdown notification
            self.after(0, lambda: self._gw_update_progress(0.05, "Stage 1: USB Port Lockdown check..."))
            usb_status = get_usb_storage_status()

            # Stage 2 & 3: Threat Analysis + Classification
            self.after(0, lambda: self._gw_update_progress(0.1, "Stage 2: Collecting and analyzing files..."))

            def progress_cb(current, total, filename):
                pct = 0.1 + (0.7 * current / max(total, 1))
                self.after(0, lambda c=current, t=total, f=filename:
                    self._gw_update_progress(pct, f"Analyzing ({c}/{t}): {f}"))

            results, summary = self.threat_analyzer.run_full_scan(drive_path, progress_callback=progress_cb)

            # Store results
            self.gateway_scan_results = results
            self.gateway_scan_summary = summary

            self.after(0, lambda: self._gw_update_progress(0.85, "Stage 3: Threat classification complete."))

            # Display results on main thread (Stage 4: User Decision)
            self.after(0, lambda: self._gw_update_progress(0.95, "Stage 4: Presenting results for review..."))
            self.after(100, lambda: self._gw_scan_complete(results, summary, drive_path))

        except Exception as e:
            logger.error(f"Gateway scan error: {e}")
            self.after(0, lambda: self._gw_scan_error(str(e)))

    def _gw_update_progress(self, value: float, text: str):
        """Update progress bar and label."""
        if self.current_view != "gateway":
            return
        try:
            self.gw_progress_bar.set(value)
            self.gw_progress_label.configure(text=text)
        except Exception:
            pass

    def _gw_scan_error(self, error_msg: str):
        """Handle scan error."""
        self.gw_scan_btn.configure(state="normal", text="🔍 Scan & Analyze")
        self.gw_progress_label.configure(text=f"Error: {error_msg}")
        messagebox.showerror("Scan Error", f"Security scan failed:\n{error_msg}")

    def _gw_scan_complete(self, results, summary, drive_path):
        """Called when scan completes — show results and decision buttons."""
        self.gw_scan_btn.configure(state="normal", text="🔍 Scan & Analyze")
        self.gw_progress_bar.set(1.0)
        self.gw_progress_label.configure(text=f"Scan complete — {summary['total']} files analyzed")

        # Update stats
        self.gw_stats["scanned"].set(str(summary["total"]))
        self.gw_stats["safe"].set(str(summary["counts"]["SAFE"]))
        self.gw_stats["suspicious"].set(str(summary["counts"]["SUSPICIOUS"]))
        self.gw_stats["dangerous"].set(str(summary["counts"]["DANGEROUS"]))

        # Store drive_path for decision
        self._gw_current_drive = drive_path

        # Log activity
        self.activity_log.log_activity(
            ActivityType.REFRESH_TRIGGERED,
            f"Security scan: {summary['total']} files, {summary['overall']} verdict on {drive_path}",
            "Security Gateway"
        )

        # Display results
        self._gw_display_results(results, summary)

    def _gw_display_results(self, results, summary):
        """Render scan results, file list, and decision buttons."""
        for w in self.gw_results_scroll.winfo_children():
            w.destroy()

        overall = summary["overall"]
        colors = {"SAFE": "#27AE60", "SUSPICIOUS": "#F39C12", "DANGEROUS": "#E74C3C"}
        icons = {"SAFE": "✅", "SUSPICIOUS": "⚠️", "DANGEROUS": "🚨"}
        color = colors.get(overall, "gray")

        # Overall verdict banner
        banner = ctk.CTkFrame(self.gw_results_scroll, fg_color=color, corner_radius=10, height=60)
        banner.pack(fill="x", padx=10, pady=(5, 10))
        banner.pack_propagate(False)

        ctk.CTkLabel(
            banner,
            text=f"{icons.get(overall, '')}  SCAN COMPLETE — OVERALL VERDICT: {overall}  "
                 f"(Max Score: {summary['max_score']}/100)",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="white"
        ).pack(expand=True)

        # Summary counts row
        counts_frame = ctk.CTkFrame(self.gw_results_scroll, fg_color="transparent")
        counts_frame.pack(fill="x", padx=10, pady=(0, 8))

        for label, val, col in [
            (f"🟢 Safe: {summary['counts']['SAFE']}", summary['counts']['SAFE'], "#27AE60"),
            (f"🟡 Suspicious: {summary['counts']['SUSPICIOUS']}", summary['counts']['SUSPICIOUS'], "#F39C12"),
            (f"🔴 Dangerous: {summary['counts']['DANGEROUS']}", summary['counts']['DANGEROUS'], "#E74C3C"),
        ]:
            ctk.CTkLabel(
                counts_frame, text=label,
                font=ctk.CTkFont(size=13, weight="bold"), text_color=col
            ).pack(side="left", padx=20)

        # File results table
        file_list_frame = ctk.CTkFrame(self.gw_results_scroll, fg_color=Theme.SECONDARY, corner_radius=10)
        file_list_frame.pack(fill="x", padx=10, pady=(0, 10))

        ctk.CTkLabel(
            file_list_frame, text="📋 File Analysis Results",
            font=ctk.CTkFont(size=14, weight="bold")
        ).pack(padx=15, pady=(10, 5), anchor="w")

        # Treeview for file list
        tree_container = ctk.CTkFrame(file_list_frame, fg_color="transparent")
        tree_container.pack(fill="x", padx=10, pady=(0, 10))

        style = ttk.Style()
        style.configure("Gateway.Treeview",
                       background="#1a1a2e",
                       foreground="white",
                       fieldbackground="#1a1a2e",
                       borderwidth=0,
                       rowheight=28,
                       font=(Theme.FONT_FAMILY, 10))
        style.map("Gateway.Treeview",
                  background=[('selected', '#00d4ff')],
                  foreground=[('selected', 'black')])
        style.configure("Gateway.Treeview.Heading",
                       background="#111820",
                       foreground="#00d4ff",
                       borderwidth=0,
                       font=(Theme.FONT_FAMILY, 10, 'bold'))

        tree = ttk.Treeview(
            tree_container,
            columns=("file", "ext", "size", "verdict", "score", "flags"),
            show="headings",
            height=min(len(results), 12),
            style="Gateway.Treeview"
        )
        tree.heading("file", text="File Name")
        tree.heading("ext", text="Type")
        tree.heading("size", text="Size")
        tree.heading("verdict", text="Verdict")
        tree.heading("score", text="Score")
        tree.heading("flags", text="Flags")
        tree.column("file", width=220)
        tree.column("ext", width=60)
        tree.column("size", width=80)
        tree.column("verdict", width=100)
        tree.column("score", width=60)
        tree.column("flags", width=300)

        for r in results:
            size_str = self._format_file_size(r["file"]["size"])
            flags_str = "; ".join(r["flags"]) if r["flags"] else "None"
            tree.insert("", "end", values=(
                r["file"]["name"],
                r["file"]["ext"],
                size_str,
                f"{r['icon']} {r['verdict']}",
                f"{r['score']}/100",
                flags_str
            ))

        tree.pack(fill="x")

        # Decision Buttons (Stage 4 & 5 & 6)
        decision_frame = ctk.CTkFrame(self.gw_results_scroll, fg_color=Theme.SECONDARY, corner_radius=10)
        decision_frame.pack(fill="x", padx=10, pady=(0, 10))

        ctk.CTkLabel(
            decision_frame, text="🎯 Security Decision — Stage 4",
            font=ctk.CTkFont(size=14, weight="bold")
        ).pack(pady=(10, 5))

        ctk.CTkLabel(
            decision_frame,
            text="Choose how to handle this device. Security key verification (Stage 5) will be required.",
            font=ctk.CTkFont(size=11), text_color="gray"
        ).pack(pady=(0, 10))

        btn_container = ctk.CTkFrame(decision_frame, fg_color="transparent")
        btn_container.pack(pady=(0, 15))

        ctk.CTkButton(
            btn_container, text="✅ Allow Safe Files",
            fg_color="#27ae60", hover_color="#2ecc71",
            command=lambda: self._gw_make_decision("ALLOW"),
            width=190, height=40,
            font=ctk.CTkFont(size=13, weight="bold")
        ).pack(side="left", padx=8)

        ctk.CTkButton(
            btn_container, text="⚠ Quarantine Threats",
            fg_color="#e67e22", hover_color="#f39c12",
            command=lambda: self._gw_make_decision("MANAGE"),
            width=190, height=40,
            font=ctk.CTkFont(size=13, weight="bold")
        ).pack(side="left", padx=8)

        ctk.CTkButton(
            btn_container, text="🚫 Block Device",
            fg_color="#c0392b", hover_color="#e74c3c",
            command=lambda: self._gw_make_decision("BLOCK"),
            width=190, height=40,
            font=ctk.CTkFont(size=13, weight="bold")
        ).pack(side="left", padx=8)

    def _gw_make_decision(self, decision: str):
        """Handle the user's security decision — Stage 5 (key verify) + Stage 6 (apply)."""
        # Stage 5: Security Key Verification
        if not self._gw_verify_security_key():
            messagebox.showerror(
                "🔐 Verification Failed",
                "Security key verification failed.\nDevice will remain in current state."
            )
            self.activity_log.log_activity(
                ActivityType.SETTINGS_CHANGED,
                "Security key verification FAILED for gateway decision",
                "Security Gateway"
            )
            return

        # Stage 6: Apply decision
        if not self.gateway_scan_results or not self.gateway_scan_summary:
            messagebox.showwarning("No Scan Data", "Please run a scan first.")
            return

        drive_path = getattr(self, '_gw_current_drive', 'Unknown')
        device_info = {
            "drive": drive_path,
            "name": drive_path,
            "scan_time": datetime.datetime.now().isoformat()
        }

        report = apply_decision(device_info, decision, self.gateway_scan_results, self.gateway_scan_summary)

        # Update USB status display
        usb_status = get_usb_storage_status()
        status_color = Theme.SUCCESS if usb_status == "Enabled" else Theme.ERROR if usb_status == "Disabled" else "gray"
        try:
            self.gw_usb_status_label.configure(text=f"USB Storage: {usb_status}", text_color=status_color)
        except Exception:
            pass

        # Log the decision
        self.activity_log.log_activity(
            ActivityType.SETTINGS_CHANGED,
            f"Security decision: {decision} for {drive_path}. Actions: {', '.join(report.get('actions', []))}",
            "Security Gateway"
        )

        # Show confirmation
        action_text = "\n".join(f"• {a}" for a in report.get("actions", []))
        icons = {"ALLOW": "✅", "MANAGE": "⚠️", "BLOCK": "🚫"}

        messagebox.showinfo(
            f"{icons.get(decision, '')} Decision Applied: {decision}",
            f"Decision: {decision}\n\nActions taken:\n{action_text}\n\n"
            f"Report saved: {report.get('report_path', 'N/A')}"
        )

    def _gw_verify_security_key(self) -> bool:
        """Stage 5: Prompt user for security key and verify against stored hash."""
        import hashlib

        dialog = ctk.CTkInputDialog(
            text="Enter your security key to authorize this action:",
            title="🔐 Security Key Verification"
        )
        entered = dialog.get_input()

        if not entered:
            return False

        # Verify against stored security key
        stored_key = self.user_profile.security_key
        entered_hash = hashlib.sha256(entered.encode()).hexdigest()
        stored_hash = hashlib.sha256(stored_key.encode()).hexdigest()

        # Allow either exact match or hash match
        if entered == stored_key or entered_hash == stored_hash:
            self.activity_log.log_activity(
                ActivityType.PROFILE_UPDATED,
                "Security key verified successfully",
                "Security Gateway"
            )
            return True

        return False

    def _format_file_size(self, size_bytes: int) -> str:
        """Format file size to human-readable string."""
        if size_bytes < 1024:
            return f"{size_bytes} B"
        elif size_bytes < 1024 * 1024:
            return f"{size_bytes / 1024:.1f} KB"
        elif size_bytes < 1024 * 1024 * 1024:
            return f"{size_bytes / (1024 * 1024):.1f} MB"
        else:
            return f"{size_bytes / (1024 * 1024 * 1024):.2f} GB"
