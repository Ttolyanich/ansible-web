import os
import json
from datetime import datetime
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet, MultiFernet

db = SQLAlchemy()

class CryptoHelper:
    """Helper for symmetric encryption/decryption of sensitive credentials."""
    _cipher = None

    @classmethod
    def get_cipher(cls):
        if cls._cipher is None:
            key = os.getenv("FERNET_KEY")
            if not key:
                # Fallback to persistent key in instance/fernet.key
                key_path = os.path.join(os.path.dirname(__file__), "instance", "fernet.key")
                os.makedirs(os.path.dirname(key_path), exist_ok=True)
                if os.path.exists(key_path):
                    with open(key_path, "rb") as f:
                        key = f.read().decode().strip()
                else:
                    new_key = Fernet.generate_key().decode()
                    with open(key_path, "wb") as f:
                        f.write(new_key.encode())
                    try:
                        os.chmod(key_path, 0o600)
                    except Exception:
                        pass
                    key = new_key
            primary_key = key.encode() if isinstance(key, str) else key
            ciphers = [Fernet(primary_key)]
            legacy_keys_env = os.getenv("LEGACY_FERNET_KEYS", "").strip()
            if legacy_keys_env:
                for lk in legacy_keys_env.split(","):
                    lk = lk.strip()
                    if lk:
                        try:
                            ciphers.append(Fernet(lk.encode()))
                        except Exception:
                            pass
            cls._cipher = MultiFernet(ciphers)
        return cls._cipher

    @classmethod
    def encrypt(cls, text: str) -> str:
        if not text:
            return ""
        cipher = cls.get_cipher()
        return cipher.encrypt(text.encode("utf-8")).decode("utf-8")

    @classmethod
    def decrypt(cls, token: str) -> str:
        if not token:
            return ""
        cipher = cls.get_cipher()
        try:
            return cipher.decrypt(token.encode("utf-8")).decode("utf-8")
        except Exception:
            return ""


class User(UserMixin, db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=True) # nullable for LDAP domain users
    role = db.Column(db.String(20), nullable=False, default="operator") # 'admin', 'linux_admin', 'windows_admin', 'operator', 'auditor'
    auth_source = db.Column(db.String(20), nullable=False, default="local") # 'local' or 'ldap'
    display_name = db.Column(db.String(120), nullable=True)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password: str):
        if password:
            self.password_hash = generate_password_hash(password)
        else:
            self.password_hash = "!ldap_no_local_password"

    def check_password(self, password: str) -> bool:
        if not self.password_hash or self.password_hash.startswith("!") or self.auth_source == "ldap":
            return False
        return check_password_hash(self.password_hash, password)

    @property
    def is_ldap(self) -> bool:
        return self.auth_source == "ldap"

    @property
    def display_label(self) -> str:
        return self.display_name or self.username

    @property
    def auth_source_badge_html(self) -> str:
        if self.auth_source == "ldap":
            return '<span class="px-2 py-0.5 rounded text-xs bg-sky-950 text-sky-300 border border-sky-800 font-semibold" title="Авторизация через домен Active Directory"><i class="fa-brands fa-windows mr-1 text-sky-400"></i>Active Directory</span>'
        return '<span class="px-2 py-0.5 rounded text-xs bg-slate-800 text-slate-300 border border-slate-700 font-medium" title="Локальная учетная запись панели"><i class="fa-solid fa-database mr-1 text-slate-400"></i>Локальный</span>'

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def is_linux_admin(self) -> bool:
        return self.role == "linux_admin"

    @property
    def is_windows_admin(self) -> bool:
        return self.role == "windows_admin"

    @property
    def is_operator(self) -> bool:
        return self.role == "operator"

    @property
    def is_auditor(self) -> bool:
        return self.role == "auditor"

    @property
    def is_read_only(self) -> bool:
        return self.role == "auditor"

    @property
    def can_manage_linux(self) -> bool:
        return self.role in ("admin", "linux_admin", "operator")

    @property
    def can_manage_windows(self) -> bool:
        return self.role in ("admin", "windows_admin", "operator")

    @property
    def is_zone_admin(self) -> bool:
        return self.role in ("admin", "linux_admin", "windows_admin")

    @property
    def can_create_playbooks(self) -> bool:
        return self.role in ("admin", "linux_admin", "windows_admin")

    def can_edit_host(self, os_type: str) -> bool:
        """Only global admin or OS-zone admin can create/modify host inventory settings."""
        if self.is_admin:
            return True
        os_clean = (os_type or "linux").lower()
        if self.role == "linux_admin":
            return os_clean in ("linux", "unknown")
        if self.role == "windows_admin":
            return os_clean == "windows"
        return False

    def can_run_on_os(self, os_type: str) -> bool:
        """Check if user has permission to perform actions on host with given OS."""
        if self.is_read_only:
            return False
        if self.role in ("admin", "operator"):
            return True
        os_clean = (os_type or "linux").lower()
        if self.role == "linux_admin":
            return os_clean in ("linux", "unknown")
        if self.role == "windows_admin":
            return os_clean == "windows"
        return False

    def can_run_playbook(self, playbook_meta_or_filename, target_os=None) -> bool:
        """Check if user can run this specific playbook."""
        if self.is_read_only:
            return False
        if self.role in ("admin", "operator"):
            return True
        if target_os is not None:
            resolved_os = str(target_os).lower()
        elif isinstance(playbook_meta_or_filename, dict):
            resolved_os = str(playbook_meta_or_filename.get("target_os", "all")).lower()
        else:
            resolved_os = str(playbook_meta_or_filename).lower() if playbook_meta_or_filename else "all"

        if resolved_os == "all":
            return True
        if self.role == "linux_admin":
            return resolved_os == "linux"
        if self.role == "windows_admin":
            return resolved_os == "windows"
        return False

    @property
    def role_title(self) -> str:
        titles = {
            "admin": "Глобальный администратор",
            "linux_admin": "Linux-специалист",
            "windows_admin": "Windows-специалист",
            "operator": "Общий оператор",
            "auditor": "Аудитор"
        }
        return titles.get(self.role, self.role.capitalize())

    @property
    def role_badge_html(self) -> str:
        badges = {
            "admin": '<span class="px-2 py-0.5 rounded text-xs bg-purple-950 text-purple-300 border border-purple-800 font-semibold"><i class="fa-solid fa-crown mr-1 text-purple-400"></i>Глобальный админ</span>',
            "linux_admin": '<span class="px-2 py-0.5 rounded text-xs bg-emerald-950 text-emerald-300 border border-emerald-800 font-semibold"><i class="fa-brands fa-linux mr-1 text-emerald-400"></i>Linux-специалист</span>',
            "windows_admin": '<span class="px-2 py-0.5 rounded text-xs bg-sky-950 text-sky-300 border border-sky-800 font-semibold"><i class="fa-brands fa-windows mr-1 text-sky-400"></i>Windows-специалист</span>',
            "operator": '<span class="px-2 py-0.5 rounded text-xs bg-blue-950 text-blue-300 border border-blue-800 font-semibold"><i class="fa-solid fa-play mr-1 text-blue-400"></i>Общий оператор</span>',
            "auditor": '<span class="px-2 py-0.5 rounded text-xs bg-amber-950 text-amber-300 border border-amber-800 font-semibold"><i class="fa-solid fa-eye mr-1 text-amber-400"></i>Аудитор</span>'
        }
        return badges.get(self.role, f'<span class="px-2 py-0.5 rounded text-xs bg-slate-800 text-slate-300">{self.role}</span>')


class StaffMember(db.Model):
    __tablename__ = "staff_members"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    username = db.Column(db.String(80), unique=True, nullable=False)
    ssh_public_key = db.Column(db.Text, nullable=True)
    encrypted_password = db.Column(db.Text, nullable=True)
    sudo_enabled = db.Column(db.Boolean, default=True)
    department = db.Column(db.String(100), nullable=True)
    is_system = db.Column(db.Boolean, default=False)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    @property
    def password(self) -> str:
        return CryptoHelper.decrypt(self.encrypted_password)

    @password.setter
    def password(self, val: str):
        self.encrypted_password = CryptoHelper.encrypt(val) if val else ""

    def key_fingerprint_short(self) -> str:
        if not self.ssh_public_key:
            return "Без ключа"
        parts = self.ssh_public_key.strip().split()
        if len(parts) >= 2:
            ktype = parts[0]
            kbody = parts[1]
            return f"{ktype} ...{kbody[-12:]}"
        return "SSH-ключ задан"


class ZabbixSetting(db.Model):
    __tablename__ = "zabbix_settings"
    id = db.Column(db.Integer, primary_key=True)
    url = db.Column(db.String(255), nullable=False, default="http://zabbix-server/api_jsonrpc.php")

    encrypted_token = db.Column(db.Text, nullable=True) # API Token
    verify_ssl = db.Column(db.Boolean, default=False)
    auto_sync = db.Column(db.Boolean, default=False)
    sync_interval_mins = db.Column(db.Integer, default=60)
    last_sync_at = db.Column(db.DateTime, nullable=True)
    last_sync_status = db.Column(db.String(50), default="never")
    last_sync_message = db.Column(db.Text, nullable=True)
    last_sync_count = db.Column(db.Integer, default=0)

    @property
    def token(self) -> str:
        return CryptoHelper.decrypt(self.encrypted_token)

    @token.setter
    def token(self, val: str):
        self.encrypted_token = CryptoHelper.encrypt(val) if val else ""


class CredentialProfile(db.Model):
    """SSH Credentials Profile (e.g. Linux root, Linux sysadmin, Windows Administrator)."""
    __tablename__ = "credential_profiles"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False) # e.g. "Default Linux (root)"
    os_type = db.Column(db.String(20), nullable=False, default="linux") # 'linux' or 'windows'
    ssh_user = db.Column(db.String(80), nullable=False, default="root")
    ssh_port = db.Column(db.Integer, nullable=False, default=22)
    auth_type = db.Column(db.String(20), default="key") # 'key' or 'password'
    
    encrypted_private_key = db.Column(db.Text, nullable=True)
    encrypted_passphrase = db.Column(db.Text, nullable=True)
    encrypted_password = db.Column(db.Text, nullable=True)
    encrypted_sudo_password = db.Column(db.Text, nullable=True)
    
    become_method = db.Column(db.String(20), default="sudo") # 'sudo', 'su', 'none'
    is_default = db.Column(db.Boolean, default=False) # default profile for this os_type
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # Decrypted property accessors
    @property
    def private_key(self) -> str:
        return CryptoHelper.decrypt(self.encrypted_private_key)

    @private_key.setter
    def private_key(self, val: str):
        self.encrypted_private_key = CryptoHelper.encrypt(val) if val else ""

    @property
    def passphrase(self) -> str:
        return CryptoHelper.decrypt(self.encrypted_passphrase)

    @passphrase.setter
    def passphrase(self, val: str):
        self.encrypted_passphrase = CryptoHelper.encrypt(val) if val else ""

    @property
    def password(self) -> str:
        return CryptoHelper.decrypt(self.encrypted_password)

    @password.setter
    def password(self, val: str):
        self.encrypted_password = CryptoHelper.encrypt(val) if val else ""

    @property
    def sudo_password(self) -> str:
        return CryptoHelper.decrypt(self.encrypted_sudo_password)

    @sudo_password.setter
    def sudo_password(self, val: str):
        self.encrypted_sudo_password = CryptoHelper.encrypt(val) if val else ""


class HostGroup(db.Model):
    """Zabbix Host Group (representing a company / department)."""
    __tablename__ = "host_groups"
    id = db.Column(db.Integer, primary_key=True)
    zabbix_groupid = db.Column(db.String(50), unique=True, nullable=False)
    name = db.Column(db.String(255), nullable=False)
    credential_id = db.Column(db.Integer, db.ForeignKey("credential_profiles.id", ondelete="SET NULL"), nullable=True)
    
    credential = db.relationship("CredentialProfile", foreign_keys=[credential_id])
    hosts = db.relationship("Host", backref="group", lazy="dynamic", cascade="all, delete-orphan")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


# Many-to-Many association for internal custom groups / tags
host_custom_groups = db.Table(
    "host_custom_groups",
    db.Column("host_id", db.Integer, db.ForeignKey("hosts.id", ondelete="CASCADE"), primary_key=True),
    db.Column("custom_group_id", db.Integer, db.ForeignKey("custom_groups.id", ondelete="CASCADE"), primary_key=True)
)


class CustomGroup(db.Model):
    """Internal service group/tag for flexible host categorization, filtering and exclusions."""
    __tablename__ = "custom_groups"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), unique=True, nullable=False)
    description = db.Column(db.String(255), nullable=True)
    color = db.Column(db.String(30), default="blue") # 'red', 'blue', 'amber', 'emerald', 'purple', 'slate'
    is_system = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Host(db.Model):
    """Target Server."""
    __tablename__ = "hosts"
    id = db.Column(db.Integer, primary_key=True)
    zabbix_hostid = db.Column(db.String(50), unique=True, nullable=False)
    name = db.Column(db.String(255), nullable=False)
    ip_address = db.Column(db.String(100), nullable=False)
    ssh_port = db.Column(db.Integer, nullable=True) # Custom SSH port override (e.g. 2222)
    is_ip_manually_set = db.Column(db.Boolean, default=False)
    ip_source = db.Column(db.String(30), default="zabbix") # 'zabbix', 'vpn_comment', 'manual'
    zabbix_agent_ip = db.Column(db.String(100), default="") # original interface IP from Zabbix
    zabbix_description = db.Column(db.Text, default="") # host comment from Zabbix
    proxy_hostid = db.Column(db.String(50), default="0") # Zabbix proxy ID if behind proxy
    os_type = db.Column(db.String(20), default="unknown") # 'linux', 'windows', 'network', 'unknown'
    is_os_manually_set = db.Column(db.Boolean, default=False) # Protected from Zabbix auto-detection override
    zabbix_templates = db.Column(db.Text, default="")
    group_id = db.Column(db.Integer, db.ForeignKey("host_groups.id", ondelete="CASCADE"), nullable=True)
    credential_id = db.Column(db.Integer, db.ForeignKey("credential_profiles.id", ondelete="SET NULL"), nullable=True)
    
    override_credential = db.relationship("CredentialProfile", foreign_keys=[credential_id])
    custom_groups = db.relationship(
        "CustomGroup",
        secondary=host_custom_groups,
        backref=db.backref("hosts", lazy="dynamic"),
        lazy="selectin"
    )
    last_status = db.Column(db.String(20), default="unknown") # 'online', 'offline', 'unknown'
    last_checked_at = db.Column(db.DateTime, nullable=True)
    last_error = db.Column(db.Text, nullable=True)
    is_enabled = db.Column(db.Boolean, default=True)
    is_ignored = db.Column(db.Boolean, default=False) # True for iDRAC, IPMI, NAS, Network, UPS, etc.
    is_ignored_manually_set = db.Column(db.Boolean, default=False)
    device_type = db.Column(db.String(50), default="server") # 'server', 'idrac_ipmi', 'nas', 'network', 'ups', 'other'
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    @property
    def is_domain_controller(self) -> bool:
        """Check if host is marked as a Domain Controller."""
        for cg in (self.custom_groups or []):
            if cg.name.lower() in ["контроллеры домена", "domain controllers", "dc"]:
                return True
        name_l = (self.name or "").lower()
        tmpl_l = (self.zabbix_templates or "").lower()
        if "_dc" in name_l or "-dc" in name_l or name_l.endswith("dc") or name_l.startswith("dc-") or "domain controller" in tmpl_l:
            return True
        return False

    @property
    def is_manual_origin(self) -> bool:
        """Host created from scratch via manual creation form."""
        return bool(self.zabbix_hostid and str(self.zabbix_hostid).startswith("manual_"))

    @property
    def is_manual(self) -> bool:
        """Check if host was added manually or has manually overridden connection parameters."""
        if self.is_manual_origin:
            return True
        if self.ip_source == "manual" or self.is_ip_manually_set:
            return True
        return False

    @property
    def is_recent(self) -> bool:
        """Check if host was created within the last 48 hours."""
        if not self.created_at:
            return False
        return (datetime.utcnow() - self.created_at).total_seconds() < 172800



class TaskJob(db.Model):
    """Background execution job (Ansible or Sync)."""
    __tablename__ = "task_jobs"
    id = db.Column(db.Integer, primary_key=True)
    task_type = db.Column(db.String(50), nullable=False) # 'ping', 'user_create', 'user_delete', 'zabbix_sync'
    status = db.Column(db.String(20), default="pending") # 'pending', 'running', 'success', 'failed', 'partial'
    summary = db.Column(db.String(255), default="")
    filter_info = db.Column(db.Text, default="")
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    
    user = db.relationship("User")
    target_count = db.Column(db.Integer, default=0)
    success_count = db.Column(db.Integer, default=0)
    failed_count = db.Column(db.Integer, default=0)
    
    log_output = db.Column(db.Text, default="")
    details_json = db.Column(db.Text, default="{}") # Host-by-host result breakdown
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    finished_at = db.Column(db.DateTime, nullable=True)

    @property
    def details(self):
        try:
            return json.loads(self.details_json) if self.details_json else {}
        except Exception:
            return {}

    @details.setter
    def details(self, val):
        self.details_json = json.dumps(val, ensure_ascii=False)


class AuditLog(db.Model):
    """Audit log for user operations."""
    __tablename__ = "audit_logs"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    user = db.relationship("User")
    action = db.Column(db.String(50), nullable=False)
    target = db.Column(db.String(255), nullable=True)
    description = db.Column(db.Text, nullable=True)
    ip_address = db.Column(db.String(50), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class LoginRateLimit(db.Model):
    """Track failed login attempts for brute-force protection."""
    __tablename__ = "login_rate_limits"
    id = db.Column(db.Integer, primary_key=True)
    rate_key = db.Column(db.String(100), index=True, nullable=False)
    attempt_time = db.Column(db.Float, index=True, nullable=False)
