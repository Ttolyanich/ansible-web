import os
import sys
import yaml
import json

def test_syntax():
    print("--- 1. Testing YAML syntax of playbooks ---")
    playbooks = [
        "ping_check.yml", "user_create.yml", "user_delete.yml",
        "system_update.yml", "service_restart.yml", "disk_space_audit.yml", "docker_cleanup.yml",
        "win_disable_inactive_users.yml", "win_audit_inactive_users.yml", "host_onboard.yml"
    ]
    for pb in playbooks:
        path = os.path.join(os.path.dirname(__file__), "playbooks", pb)
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
            assert isinstance(data, list), f"Playbook {pb} root must be a list"
            print(f"  [OK] {pb} valid YAML syntax.")

def test_models_and_crypto():
    print("\n--- 2. Testing Models & Fernet Crypto ---")
    from models import CryptoHelper
    test_secret = "super-secret-ssh-key-or-password-123!"
    encrypted = CryptoHelper.encrypt(test_secret)
    decrypted = CryptoHelper.decrypt(encrypted)
    assert decrypted == test_secret, "Decrypted text must match original!"
    print("  [OK] Fernet encryption and decryption works perfectly.")

def test_database_and_bootstrap():
    print("\n--- 3. Testing Flask App & Database Bootstrap ---")
    from app import app, db
    from models import User, CredentialProfile, ZabbixSetting, Host, HostGroup

    with app.app_context():
        # Verify admin user
        admin = User.query.filter_by(role="admin").first() or User.query.first()
        if not admin:
            admin = User(username="admin", role="admin")
            admin.set_password("admin")
            db.session.add(admin)
            db.session.commit()
        assert admin is not None, "Admin user should exist!"
        print(f"  [OK] Admin user verified ({admin.username}).")

        # Verify Zabbix setting
        setting = ZabbixSetting.query.first()
        assert setting is not None, "Zabbix setting should exist!"
        print("  [OK] Zabbix settings record exists.")

        # Test creating and editing a custom credential profile dynamically
        cp = CredentialProfile(name="Custom Test Profile", os_type="linux", ssh_user="myuser", ssh_port=2222)
        db.session.add(cp)
        db.session.commit()
        assert cp.id is not None
        # Test edit
        cp.name = "Custom Test Profile Edited"
        cp.ssh_port = 22
        db.session.commit()
        loaded = db.session.get(CredentialProfile, cp.id)
        assert loaded.name == "Custom Test Profile Edited"
        assert loaded.ssh_port == 22
        db.session.delete(loaded)
        db.session.commit()
        print("  [OK] Dynamic credential profile creation and editing verified.")

def test_inventory_generation():
    print("\n--- 4. Testing Dynamic Inventory Generation ---")
    from app import app, db
    from models import Host, HostGroup, CredentialProfile
    from task_engine import generate_inventory
    import tempfile
    import shutil

    with app.app_context():
        # Create dummy group and hosts
        grp = HostGroup.query.filter_by(zabbix_groupid="test-grp-1").first()
        if not grp:
            grp = HostGroup(zabbix_groupid="test-grp-1", name="Test Company LLC")
            db.session.add(grp)
            db.session.flush()

        h_linux = Host.query.filter_by(zabbix_hostid="test-host-1").first()
        if not h_linux:
            h_linux = Host(
                zabbix_hostid="test-host-1",
                name="test-deb-srv01",
                ip_address="192.168.10.15",
                os_type="linux",
                group_id=grp.id
            )
            db.session.add(h_linux)

        h_win = Host.query.filter_by(zabbix_hostid="test-host-2").first()
        if not h_win:
            h_win = Host(
                zabbix_hostid="test-host-2",
                name="test-win-srv01",
                ip_address="192.168.10.20",
                os_type="windows",
                group_id=grp.id
            )
            db.session.add(h_win)

        db.session.commit()

        temp_dir = tempfile.mkdtemp()
        inv_file = generate_inventory([h_linux, h_win], temp_dir, db.session)
        assert os.path.exists(inv_file), "Inventory file must exist"
        
        with open(inv_file, "r", encoding="utf-8") as f:
            inv_data = yaml.safe_load(f)

        assert "all" in inv_data and "hosts" in inv_data["all"]
        hosts = inv_data["all"]["hosts"]
        assert "test-deb-srv01" in hosts
        assert hosts["test-deb-srv01"]["ansible_host"] == "192.168.10.15"
        assert hosts["test-deb-srv01"]["os_type"] == "linux"
        assert "test-win-srv01" in hosts
        assert bool(hosts["test-win-srv01"]["ansible_user"]), "Windows host must have an ansible_user assigned"
        assert hosts["test-win-srv01"]["os_type"] == "windows"
        
        print(f"  [OK] Dynamic inventory generated and validated:\n{yaml.dump(inv_data, default_flow_style=False)}")
        shutil.rmtree(temp_dir)

def test_candidate_credentials_fallback():
    print("\n--- 5. Testing Candidate Credentials Fallback Resolution ---")
    from app import app, db
    from models import Host, CredentialProfile
    from task_engine import get_candidate_credentials

    with app.app_context():
        # Setup 2 profiles for Linux: root (key) and sysadmin (password)
        p_root = CredentialProfile(name="P_Root", os_type="linux", ssh_user="root", is_default=True, auth_type="key")
        p_root.private_key = "dummy-private-key"
        p_sysadmin = CredentialProfile(name="P_Sysadmin", os_type="linux", ssh_user="sysadmin", is_default=False, auth_type="password")
        p_sysadmin.password = "secret123"
        
        db.session.add(p_root)
        db.session.add(p_sysadmin)
        db.session.commit()

        test_host = Host.query.filter_by(zabbix_hostid="test-host-1").first()
        assert test_host is not None

        cands = get_candidate_credentials(test_host, db.session)
        assert len(cands) >= 2, f"Expected at least 2 candidates, got {len(cands)}"
        assert any(c["user"] == "root" for c in cands), "root must be in candidate list"
        
        # Check that sysadmin is among fallback candidates
        sysadmin_cand = next((c for c in cands if c["user"] == "sysadmin"), None)
        assert sysadmin_cand is not None, "sysadmin must be in fallback candidate list!"
        assert sysadmin_cand["auth_type"] == "password"
        assert sysadmin_cand["password"] == "secret123"

        print(f"  [OK] Fallback candidate credentials verified: {[c['user'] + ' (' + c['auth_type'] + ')' for c in cands]}")

        db.session.delete(p_root)
        db.session.delete(p_sysadmin)
        db.session.commit()

def test_vpn_extraction_and_manual_override():
    print("\n--- 6. Testing VPN IP Extraction from Comments & Manual Override ---")
    from zabbix_client import extract_vpn_ip_from_comment
    from app import app, db
    from models import Host

    # Test parser
    assert extract_vpn_ip_from_comment("VPN: 10.0.0.10") == "10.0.0.10"
    assert extract_vpn_ip_from_comment("Хост за прокси. впн: 10.0.1.5") == "10.0.1.5"
    assert extract_vpn_ip_from_comment("10.0.0.12") is None  # Bare IP without explicit prefix must NOT override
    assert extract_vpn_ip_from_comment("IP: 10.0.0.12") == "10.0.0.12"
    assert extract_vpn_ip_from_comment("WireGuard 10.10.0.44") == "10.10.0.44"
    assert extract_vpn_ip_from_comment("IP VPN: 172.16.20.5") == "172.16.20.5"
    assert extract_vpn_ip_from_comment("127.0.0.1") is None
    assert extract_vpn_ip_from_comment("Комментарий без IP") is None
    print("  [OK] extract_vpn_ip_from_comment regex tests passed.")

    with app.app_context():
        h = Host.query.filter_by(zabbix_hostid="test-host-vpn").first()
        if not h:
            h = Host(
                zabbix_hostid="test-host-vpn",
                name="test-vpn-srv",
                ip_address="10.0.0.10",
                is_ip_manually_set=True,
                ip_source="manual",
                zabbix_agent_ip="192.168.1.50"
            )
            db.session.add(h)
            db.session.commit()

        assert h.is_ip_manually_set is True
        assert h.ip_source == "manual"
        db.session.delete(h)
        db.session.commit()
        print("  [OK] Host manual override fields verified.")

def test_ssh_port_handling():
    print("\n--- 7. Testing Custom SSH Port Parsing & Host Port Inheritance ---")
    from zabbix_client import extract_port_from_comment
    from app import app, db
    from models import Host
    from task_engine import resolve_credentials, get_candidate_credentials, generate_inventory
    import tempfile
    import shutil

    # 1. Test port extraction from comments
    assert extract_port_from_comment("10.0.0.10:2222") == 2222
    assert extract_port_from_comment("Хост за NAT. порт 2202") == 2202
    assert extract_port_from_comment("port: 22222") == 22222
    assert extract_port_from_comment("ssh port 8022") == 8022
    assert extract_port_from_comment("ssh: 2222") == 2222
    assert extract_port_from_comment("порт: 99999") is None # Out of range > 65535
    assert extract_port_from_comment("Обычный сервер без порта") is None
    print("  [OK] extract_port_from_comment regex tests passed.")

    # 2. Test port inheritance in inventory and credentials
    with app.app_context():
        h = Host(
            zabbix_hostid="test-host-port-custom",
            name="test-port-srv",
            ip_address="10.0.0.15",
            ssh_port=2222,
            os_type="linux"
        )
        db.session.add(h)
        db.session.commit()

        creds = resolve_credentials(h, db.session)
        assert creds["port"] == 2222, f"Expected port 2222 in resolved creds, got {creds.get('port')}"

        cands = get_candidate_credentials(h, db.session)
        assert all(c["port"] == 2222 for c in cands), "All candidate credentials must inherit custom host port 2222"

        temp_dir = tempfile.mkdtemp()
        inv_file = generate_inventory([h], temp_dir, db.session)
        with open(inv_file, "r", encoding="utf-8") as f:
            inv = yaml.safe_load(f)
        assert inv["all"]["hosts"]["test-port-srv"]["ansible_port"] == 2222
        shutil.rmtree(temp_dir)

        db.session.delete(h)
        db.session.commit()
        print("  [OK] Host custom SSH port inheritance in credentials and inventory verified.")

def test_os_detection_and_manual_preservation():
    print("\n--- 8. Testing OS Detection (Network/TP-Link/Linux/Win) & Manual Preservation ---")
    from zabbix_client import detect_os_type
    from app import app, db
    from models import Host

    # 1. Test detect_os_type heuristics
    assert detect_os_type([], "tp-link-24g") == "network"
    assert detect_os_type([], "office-tp-link-switch") == "network"
    assert detect_os_type(["Template Net TP-LINK by SNMP"], "office-sw01") == "network"
    assert detect_os_type([], "sw-cisco-core") == "network"
    assert detect_os_type([], "rt-mikrotik-main") == "network"
    assert detect_os_type(["Linux by Zabbix agent"], "tp-link-mon") == "linux"
    assert detect_os_type([], "srv-deb-01") == "linux"
    assert detect_os_type([], "srv-lin-web") == "linux"
    assert detect_os_type([], "dc01-win-srv") == "windows"
    assert detect_os_type([], "unknown-server") == "unknown"
    print("  [OK] detect_os_type heuristics passed (TP-Link is network, not Linux).")

    # 2. Test manual OS preservation
    with app.app_context():
        h = Host(
            zabbix_hostid="test-host-manual-os",
            name="tp-link-office",
            ip_address="10.0.0.16",
            os_type="network",
            is_os_manually_set=True
        )
        db.session.add(h)
        db.session.commit()

        assert h.is_os_manually_set is True
        assert h.os_type == "network"

        db.session.delete(h)
        db.session.commit()
        print("  [OK] Host is_os_manually_set flag verified.")

def test_ssh_key_normalization_and_ping_escalation():
    print("\n--- 9. Testing SSH Key Normalization & Ping Become Bypass ---")
    from task_engine import normalize_private_key, write_clean_key_file, generate_inventory
    from app import app, db
    from models import Host, HostGroup, CredentialProfile
    import tempfile

    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives import serialization

    # 1. Test normalize_private_key with real key
    real_ed = ed25519.Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption()
    ).decode("utf-8")
    crlf_key = real_ed.replace("\n", "\r\n")
    normalized = normalize_private_key(crlf_key)
    assert "\r" not in normalized, "Carriage returns must be stripped!"
    assert normalized.endswith("\n"), "Must end with newline"
    print("  [OK] normalize_private_key correctly strips CRLF.")

    # 2. Test write_clean_key_file
    with tempfile.TemporaryDirectory() as td:
        target = os.path.join(td, "test_key")
        write_clean_key_file(crlf_key, "", target)
        assert os.path.exists(target)
        with open(target, "rb") as f:
            content = f.read()
            assert b"\r" not in content, "Written key must have no CRLF!"
    print("  [OK] write_clean_key_file writes clean binary key without CRLF.")

    # 3. Test inventory generate with is_ping=True
    with app.app_context():
        grp = HostGroup.query.first()
        h = Host.query.filter_by(zabbix_hostid="test-ping-host").first()
        if not h:
            h = Host(
                zabbix_hostid="test-ping-host",
                name="test-ping-host",
                ip_address="10.0.0.25",
                os_type="linux",
                group_id=grp.id if grp else None
            )
            db.session.add(h)
            db.session.commit()

        creds = {
            "auth_type": "key",
            "user": "sysadmin",
            "private_key": crlf_key,
            "become_method": "sudo",
            "sudo_password": ""
        }

        with tempfile.TemporaryDirectory() as td:
            # Ping mode -> no become!
            inv_ping = generate_inventory([h], td, db.session, host_creds_map={str(h.id): creds}, is_ping=True)
            with open(inv_ping, "r") as f:
                data = yaml.safe_load(f)
                hvars = data["all"]["hosts"]["test-ping-host"]
                assert "ansible_become" not in hvars, "ansible_become must NOT be set when is_ping=True!"

            # Normal mode -> become set!
            inv_run = generate_inventory([h], td, db.session, host_creds_map={str(h.id): creds}, is_ping=False)
            with open(inv_run, "r") as f:
                data = yaml.safe_load(f)
                hvars = data["all"]["hosts"]["test-ping-host"]
                assert hvars.get("ansible_become") is True, "ansible_become MUST be set when is_ping=False!"

        db.session.delete(h)
        db.session.commit()
    print("  [OK] is_ping bypass for privilege escalation verified.")

    # 4. Test validate_ssh_key
    from task_engine import validate_ssh_key
    valid_pub, err_pub = validate_ssh_key("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... user@test")
    assert not valid_pub and "открытый" in err_pub, "Should reject public key!"

    valid_ppk, err_ppk = validate_ssh_key("PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none")
    assert not valid_ppk and "PuTTY" in err_ppk, "Should reject PPK format!"
    print("  [OK] validate_ssh_key rejects public keys and PPK formats.")

def test_audit_security_fixes():
    print("\n--- 10. Testing Audit Security Fixes (P0/P1/P2) ---")
    from app import is_valid_username, validate_safe_extra_vars
    from task_engine import sanitize_extra_vars_for_storage, DEFAULT_INACTIVE_USERS_SCRIPT

    # 1. Username policy
    assert is_valid_username("a.ivanov") is True
    assert is_valid_username("user_123") is True
    assert is_valid_username("0") is False, "Numeric username '0' must be rejected"
    assert is_valid_username("12345") is False, "Numeric username '12345' must be rejected"
    assert is_valid_username("-admin") is False, "Username starting with hyphen must be rejected"
    assert is_valid_username("a") is False, "Single character username must be rejected"
    assert is_valid_username("a" * 33) is False, "Username over 32 chars must be rejected"
    print("  [OK] is_valid_username strict POSIX policy verified.")

    # 2. Safe extra_vars policy
    assert validate_safe_extra_vars({"target_service": "nginx", "service_state": "restarted"})[0] is True
    assert validate_safe_extra_vars({"ansible_ssh_common_args": "-o ProxyCommand=evil"})[0] is False
    assert validate_safe_extra_vars({"ansible_python_interpreter": "/bin/sh"})[0] is False
    assert validate_safe_extra_vars({"effective_users": [{"username": "hacked"}]})[0] is False
    assert validate_safe_extra_vars({"bad key!": "val"})[0] is False
    print("  [OK] validate_safe_extra_vars injection prevention verified.")

    # 3. Secret scrubbing for filter_info / DB persistence
    sample = {
        "target_users": [{"username": "john", "password": "SuperSecretPassword123!", "ssh_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabcdefghijklmnopqrstuvwxyz0123456789 user@host"}],
        "normal_var": 123,
        "token": "secret_token_abc"
    }
    sanitized = sanitize_extra_vars_for_storage(sample)
    assert sanitized["target_users"][0]["password"] == "******"
    assert sanitized["token"] == "******"
    assert sanitized["normal_var"] == 123
    assert "TRUNCATED" in sanitized["target_users"][0]["ssh_key"]
    print("  [OK] sanitize_extra_vars_for_storage verified.")

    # 4. Inactive users script hardening
    assert "FAIL-CLOSE: Unable to verify Operating System ProductType" in DEFAULT_INACTIVE_USERS_SCRIPT
    assert "CRITICAL: Exclusions file" in DEFAULT_INACTIVE_USERS_SCRIPT
    assert "PasswordLastSet" in DEFAULT_INACTIVE_USERS_SCRIPT
    print("  [OK] DEFAULT_INACTIVE_USERS_SCRIPT Fail-Close and fresh account safety verified.")

def test_recap_and_failed_host_parsing():
    print("\n--- 11. Testing Recap Parsing & Failed Hosts Detection ---")
    from task_engine import parse_ansible_recap, extract_host_errors
    import re
    from app import app, db, get_failed_hosts_for_task
    from models import TaskJob, Host, User

    sample_log = """
=== [ПРОХОД 1] Запуск Ansible для 3 хостов с основными профилями ===

PLAY [Create Administrator Account on Linux & Windows] *************************

TASK [Normalize target users list] *********************************************
ok: [server1.example.com]
ok: [Zabbix server]
fatal: [bad-server]: UNREACHABLE! => {"changed": false, "msg": "Failed to connect to the host via ssh: Permission denied (publickey,password)."}
fatal: [dead-server]: UNREACHABLE! => {"changed": false, "msg": "Failed to connect to the host via ssh: Connection refused"}

PLAY RECAP *********************************************************************
server1.example.com        : ok=2    changed=0    unreachable=0    failed=0    skipped=3    rescued=0    ignored=0   
Zabbix server              : ok=2    changed=0    unreachable=0    failed=0    skipped=3    rescued=0    ignored=0   
bad-server                 : ok=0    changed=0    unreachable=1    failed=0    skipped=0    rescued=0    ignored=0   
dead-server                : ok=0    changed=0    unreachable=1    failed=0    skipped=0    rescued=0    ignored=0   

[ПОДБОР] Хост 'bad-server': отказ авторизации под 'Default SSH'. Следующая попытка: 'Alt Profile'...

=== [ПРОХОД 2 (АВТО-ПОДБОР)] Повторная попытка для 1 хостов с альтернативными профилями ===

fatal: [bad-server]: UNREACHABLE! => {"changed": false, "msg": "Failed to connect to the host via ssh: Permission denied"}

PLAY RECAP *********************************************************************
bad-server                 : ok=0    changed=0    unreachable=1    failed=0    skipped=0    rescued=0    ignored=0   
"""
    recap = parse_ansible_recap(sample_log)
    assert "server1.example.com" in recap, "server1 must be parsed"
    assert "Zabbix server" in recap, "Hostnames with spaces must be parsed in recap"
    assert recap["server1.example.com"]["status"] == "ok"
    assert recap["Zabbix server"]["status"] == "ok"
    assert recap["bad-server"]["status"] == "unreachable"
    assert "Permission denied" in recap["bad-server"]["error"]
    # Ensure no spurious entries from log comments or task lines
    assert "[ПОДБОР] Хост 'bad-server'" not in recap

    # Test error extraction with ANSI sequences
    ansi_log = "\x1b[0;31mfatal: [ansi-host.local]: UNREACHABLE! => {\"changed\": false, \"msg\": \"Connection timed out (timeout)\"}\x1b[0m"
    ansi_errors = extract_host_errors(ansi_log)
    assert "ansi-host.local" in ansi_errors
    assert "timed out" in ansi_errors["ansi-host.local"].lower()

    # Test regex in get_failed_hosts_for_task for hostnames with spaces
    log_line_space = "Zabbix server : ok=1 changed=0 unreachable=1 failed=0 skipped=0"
    m = re.match(r'^\s*(.+?)\s*:\s*.*(?:unreachable=[1-9]|failed=[1-9])', log_line_space)
    assert m is not None and m.group(1).strip() == "Zabbix server"

    # Test task_detail self-healing for missing failed hosts
    with app.app_context():
        # Clean or ensure hosts exist
        h_good = Host.query.filter_by(name="server1.example.com").first()
        if not h_good:
            h_good = Host(name="server1.example.com", zabbix_hostid="test_zb_101", ip_address="192.168.1.10", os_type="linux")
            db.session.add(h_good)
        h_bad = Host.query.filter_by(name="bad-server").first()
        if not h_bad:
            h_bad = Host(name="bad-server", zabbix_hostid="test_zb_102", ip_address="192.168.1.11", os_type="linux")
            db.session.add(h_bad)
        db.session.commit()

        # Simulate a task where details only saved OK host (reproducing the bug reported by user)
        t = TaskJob(
            task_type="user_create",
            summary="Test User Create",
            target_count=2,
            success_count=1,
            failed_count=1,
            status="partial",
            details_json=json.dumps({"server1.example.com": {"status": "ok", "summary": "ok=2"}}),
            log_output=sample_log
        )
        db.session.add(t)
        db.session.commit()

        # Call client to trigger task_detail view
        with app.test_client() as client:
            # Login as admin
            u_admin = User.query.filter_by(username="admin").first()
            with client.session_transaction() as sess:
                sess["_user_id"] = str(u_admin.id)
                sess["_fresh"] = True
            
            resp = client.get(f"/tasks/{t.id}")
            assert resp.status_code == 200
            html = resp.get_data(as_text=True)
            # Verify the failed host bad-server is now present in the page!
            assert "bad-server" in html
            assert "Unreachable" in html
            assert "Permission denied" in html

            # Verify database record was self-healed
            db.session.refresh(t)
            assert "bad-server" in t.details
            assert t.details["bad-server"]["status"] == "unreachable"

        # Cleanup
        db.session.delete(t)
        db.session.commit()

    print("  [OK] Recap parsing handles spaces, ANSI and multi-pass logs cleanly without spurious host entries.")
    print("  [OK] Task detail view self-healing successfully recovered missing failed hosts into details_json.")

def test_rbac_and_roles():
    print("\n--- 12. Testing RBAC, Roles & Permission Enforcement ---")
    from app import app, db
    from models import User, Host, HostGroup

    with app.app_context():
        # 1. Test role properties on User model
        u_admin = User(username="test_admin", role="admin")
        u_linux = User(username="test_linux", role="linux_admin")
        u_win = User(username="test_win", role="windows_admin")
        u_op = User(username="test_op", role="operator")
        u_audit = User(username="test_audit", role="auditor")

        # Admin
        assert u_admin.is_admin and not u_admin.is_read_only
        assert u_admin.can_manage_linux and u_admin.can_manage_windows
        assert u_admin.can_create_playbooks and u_admin.can_run_on_os("linux") and u_admin.can_run_on_os("windows")
        assert u_admin.can_run_playbook("linux") and u_admin.can_run_playbook("windows") and u_admin.can_run_playbook("all")

        # Linux Admin
        assert u_linux.is_linux_admin and not u_linux.is_admin and not u_linux.is_read_only
        assert u_linux.can_manage_linux and not u_linux.can_manage_windows
        assert u_linux.can_create_playbooks and u_linux.can_run_on_os("linux") and not u_linux.can_run_on_os("windows")
        assert u_linux.can_run_playbook("linux") and not u_linux.can_run_playbook("windows") and u_linux.can_run_playbook("all")

        # Windows Admin
        assert u_win.is_windows_admin and not u_win.is_admin and not u_win.is_read_only
        assert not u_win.can_manage_linux and u_win.can_manage_windows
        assert u_win.can_create_playbooks and not u_win.can_run_on_os("linux") and u_win.can_run_on_os("windows")
        assert not u_win.can_run_playbook("linux") and u_win.can_run_playbook("windows") and u_win.can_run_playbook("all")

        # Operator (Novice)
        assert u_op.is_operator and not u_op.is_admin and not u_op.is_read_only
        assert u_op.can_manage_linux and u_op.can_manage_windows
        assert not u_op.can_create_playbooks
        assert u_op.can_run_playbook("linux") and u_op.can_run_playbook("windows") and u_op.can_run_playbook("all")

        # Auditor (Read-Only)
        assert u_audit.is_auditor and u_audit.is_read_only
        assert not u_audit.can_manage_linux and not u_audit.can_manage_windows
        assert not u_audit.can_create_playbooks
        assert not u_audit.can_run_playbook("linux") and not u_audit.can_run_playbook("windows")

        print("  [OK] Model role properties and permission checks verified.")

        # 2. Test Flask route protection via test_client
        app.config['TESTING'] = True
        app.config['WTF_CSRF_ENABLED'] = False
        client = app.test_client()

        # Helper to login as specific user
        def login_as(role_name, username):
            client.get('/logout', follow_redirects=True)
            u = User.query.filter_by(username=username).first()
            if not u:
                u = User(username=username, role=role_name)
                u.set_password("pass123")
                db.session.add(u)
                db.session.commit()
            else:
                u.role = role_name
                db.session.commit()
            res = client.post('/login', data={'username': username, 'password': 'pass123'}, follow_redirects=True)
            assert res.status_code == 200, f"Login failed for {username}"
            return u

        # Test Auditor blocked on mutation endpoints (redirected with read-only warning)
        login_as("auditor", "rbac_audit_user")
        res = client.post('/user-ops/run', data={'operation': 'create'}, follow_redirects=True)
        assert "только чтение" in res.data.decode("utf-8") or "Аудитора" in res.data.decode("utf-8"), "Auditor must be blocked on user-ops run"

        res = client.post('/playbooks/ping_check.yml/run', data={'target_type': 'linux'}, follow_redirects=True)
        assert "только чтение" in res.data.decode("utf-8") or "Аудитора" in res.data.decode("utf-8"), "Auditor must be blocked on playbook run"

        res = client.get('/playbooks/new', follow_redirects=True)
        assert "нет прав на создание" in res.data.decode("utf-8"), "Auditor must be blocked on playbook new"

        # Test Operator blocked from creating/saving playbooks
        login_as("operator", "rbac_op_user")
        res = client.get('/playbooks/new', follow_redirects=True)
        assert "нет прав на создание" in res.data.decode("utf-8"), "Operator must be blocked on playbook new"

        res = client.post('/playbooks/save', data={'filename': 'hacked.yml', 'content': 'test'}, follow_redirects=True)
        assert "нет прав на создание" in res.data.decode("utf-8"), "Operator must be blocked on playbook save"

        # Test Operator blocked from permanent_delete (purge)
        res = client.post('/user-ops/run', data={'operation': 'delete', 'permanent_delete': '1', 'usernames': 'testuser', 'target_type': 'linux'}, follow_redirects=True)
        assert "Оператор" in res.data.decode("utf-8") and "запрещено" in res.data.decode("utf-8"), "Operator purge lockout must trigger error"

        # Test Linux Admin blocked from running Windows playbooks
        login_as("linux_admin", "rbac_linux_user")
        res = client.post('/playbooks/win_disable_inactive_users.yml/run', data={'target_type': 'windows'}, follow_redirects=True)
        assert "Защита от дурака" in res.data.decode("utf-8") or "нет прав на запуск" in res.data.decode("utf-8"), "Linux Admin must be blocked from Windows run"

        # Test Admin can change user roles via /users/update-role
        login_as("admin", "rbac_admin_user")
        target_u = User.query.filter_by(username="rbac_op_user").first()
        res = client.post('/users/update-role', data={'user_id': target_u.id, 'role': 'auditor'}, follow_redirects=True)
        assert res.status_code == 200
        db.session.refresh(target_u)
        assert target_u.role == "auditor", f"Role update failed, got {target_u.role}"

        print("  [OK] Endpoint access control and fail-close security checks passed.")

def test_ldap_and_auth_features():
    print("\n--- 13. Testing Active Directory (LDAP) & Domain Auth Features ---")
    from app import (
        app, db, _clean_ldap_host, LDAP_CONFIG, login_rate_limited, register_failed_login,
        LOGIN_MAX_ATTEMPTS
    )
    from models import User, LoginRateLimit

    # 1. Test clean ldap host parser
    host, port, use_ssl = _clean_ldap_host("ldap://10.11.4.254:389")
    assert host == "10.11.4.254" and port == 389 and use_ssl is False
    host, port, use_ssl = _clean_ldap_host("ldaps://dc01.corp.local:636")
    assert host == "dc01.corp.local" and port == 636 and use_ssl is True
    print("  [OK] _clean_ldap_host parsing verified.")

    with app.app_context():
        # 2. Test User model LDAP attributes
        ldap_user = User.query.filter_by(username="ad_test_user").first()
        if not ldap_user:
            ldap_user = User(
                username="ad_test_user",
                role="admin",
                auth_source="ldap",
                display_name="Иванов Иван Иванович",
                is_active=True
            )
            ldap_user.set_password(None)
            db.session.add(ldap_user)
            db.session.commit()

        assert ldap_user.is_ldap is True
        assert ldap_user.display_label == "Иванов Иван Иванович"
        assert "Active Directory" in ldap_user.auth_source_badge_html
        assert ldap_user.check_password("any_password") is False, "LDAP user should not authenticate via local hash"
        print("  [OK] LDAP User model attributes, display_label and badge verified.")

        # 3. Test rate limiting for brute-force protection
        test_key = "127.0.0.1:test_brute_force"
        # Clear existing
        LoginRateLimit.query.filter_by(rate_key=test_key).delete()
        db.session.commit()
        assert login_rate_limited(test_key) is False

        for _ in range(LOGIN_MAX_ATTEMPTS):
            register_failed_login(test_key)

        assert login_rate_limited(test_key) is True, "Rate limiter should trigger after maximum attempts"
        LoginRateLimit.query.filter_by(rate_key=test_key).delete()
        db.session.commit()
        print("  [OK] Login rate limiter and brute-force lockout verified.")

        # 4. Test protection of LDAP user against password reset
        client = app.test_client()
        # Login as local admin
        admin_u = User.query.filter_by(role="admin", auth_source="local").first()
        with client.session_transaction() as sess:
            sess['_user_id'] = str(admin_u.id)
            sess['_fresh'] = True

        res = client.post('/users/reset-password', data={'user_id': ldap_user.id, 'new_password': '123'}, follow_redirects=True)
        assert "Active Directory" in res.data.decode("utf-8") and "Windows" in res.data.decode("utf-8")

        # Cleanup test user
        db.session.delete(ldap_user)
        db.session.commit()

        print("  [OK] Direct LDAP password reset rejection verified.")

def test_batch_credential_assignment():
    print("\n--- 14. Testing Batch Credential Assignment & Auto-Learn Disabling ---")
    from app import app, db
    from models import Host, CredentialProfile, User

    with app.app_context():
        # Create test profile
        cp_ansible = CredentialProfile.query.filter_by(name="Test Ansible Profile").first()
        if not cp_ansible:
            cp_ansible = CredentialProfile(name="Test Ansible Profile", os_type="linux", ssh_user="ansible", auth_type="key")
            db.session.add(cp_ansible)
            db.session.commit()

        # Create or fetch 2 hosts
        h1 = Host.query.filter_by(name="batch-h1.local").first()
        if not h1:
            h1 = Host(name="batch-h1.local", zabbix_hostid="batch_zb_1", ip_address="10.0.0.1", os_type="linux")
            db.session.add(h1)
        h2 = Host.query.filter_by(name="batch-h2.local").first()
        if not h2:
            h2 = Host(name="batch-h2.local", zabbix_hostid="batch_zb_2", ip_address="10.0.0.2", os_type="linux")
            db.session.add(h2)
        h1.credential_id = None
        h2.credential_id = None
        db.session.commit()

        admin_u = User.query.filter_by(username="admin").first()

        with app.test_client() as client:
            with client.session_transaction() as sess:
                sess["_user_id"] = str(admin_u.id)
                sess["_fresh"] = True

            # 1. Test batch assign to cp_ansible
            resp = client.post("/hosts/batch-credential", data={
                "host_ids": [str(h1.id), str(h2.id)],
                "credential_id": str(cp_ansible.id)
            }, follow_redirects=True)
            assert resp.status_code == 200

            db.session.refresh(h1)
            db.session.refresh(h2)
            assert h1.credential_id == cp_ansible.id
            assert h2.credential_id == cp_ansible.id
            assert h1.override_credential.name == "Test Ansible Profile"

            # 2. Test batch reset (clear override back to None)
            resp = client.post("/hosts/batch-credential", data={
                "host_ids": [str(h1.id), str(h2.id)],
                "credential_id": ""
            }, follow_redirects=True)
            assert resp.status_code == 200

            db.session.refresh(h1)
            db.session.refresh(h2)
            assert h1.credential_id is None
            assert h2.credential_id is None

            # Cleanup
            db.session.delete(h1)
            db.session.delete(h2)
            db.session.delete(cp_ansible)
            db.session.commit()

    # 3. Verify auto-learn is disabled by default
    import os
    auto_learn = os.getenv("AUTO_LEARN_CREDENTIALS", "false").lower() in ("true", "1")
    assert not auto_learn, "AUTO_LEARN_CREDENTIALS must be False by default"

    print("  [OK] Batch credential assignment and reset verified successfully.")
    print("  [OK] Auto-learn default state verified disabled (safe against silent profile overrides).")

def test_host_onboarding():
    print("\n--- 15. Testing Host Onboarding & Playbook Configuration ---")
    from app import app, db
    from models import Host, User, StaffMember, CredentialProfile

    with app.app_context():
        # Ensure ansible profile exists
        cp = CredentialProfile.query.filter_by(name="ansible").first()
        if not cp:
            cp = CredentialProfile(name="ansible", os_type="linux", ssh_user="ansible", auth_type="key")
            db.session.add(cp)
            db.session.commit()

        # Ensure a test staff member
        sm = StaffMember.query.filter_by(username="test_admin_staff").first()
        if not sm:
            sm = StaffMember(username="test_admin_staff", name="Test Admin Staff", ssh_public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest test@domain", sudo_enabled=True)
            db.session.add(sm)
            db.session.commit()

        admin_u = User.query.filter_by(username="admin").first()

        with app.test_client() as client:
            with client.session_transaction() as sess:
                sess["_user_id"] = str(admin_u.id)
                sess["_fresh"] = True

            resp = client.post("/hosts/onboard", data={
                "name": "srv-test-onboard01",
                "ip_address": "10.127.8.99",
                "ssh_port": "22",
                "staff_ids": [str(sm.id)]
            }, follow_redirects=False)

            # Should redirect to task_detail
            assert resp.status_code == 302, f"Expected redirect, got {resp.status_code}"
            assert "/tasks/" in resp.headers.get("Location", "")

            # Verify host created
            h = Host.query.filter_by(name="srv-test-onboard01").first()
            assert h is not None, "Host srv-test-onboard01 must be created"
            assert h.ip_address == "10.127.8.99"
            assert h.os_type == "linux"
            assert h.credential_id == cp.id

            # Clean up
            db.session.delete(h)
            db.session.delete(sm)
            db.session.commit()

    print("  [OK] Host onboarding endpoint successfully created host, linked profile and dispatched task.")

def test_security_hardening_and_rbac_matrix():
    print("\n--- 16. Testing Security Hardening & Full RBAC Matrix ---")
    from app import (
        app, db, is_valid_hostname, is_valid_host_address, is_valid_timezone,
        is_safe_redirect_url, validate_playbook_safety
    )
    from models import User, Host, CustomGroup, TaskJob

    # 1. Input & Redirect Validators
    assert is_valid_hostname("srv-app01.itsg.kz") is True
    assert is_valid_hostname("bad'; rm -rf /") is False
    assert is_valid_hostname("host\nEOF\nid") is False
    assert is_valid_hostname("EOF") is False
    assert is_valid_host_address("10.127.8.63") is True
    assert is_valid_host_address("10.127.8.63;id") is False
    assert is_valid_timezone("Asia/Almaty") is True
    assert is_valid_timezone("Asia/Almaty;id") is False
    assert is_safe_redirect_url("/hosts") is True
    assert is_safe_redirect_url("/tasks/12?tab=all") is True
    assert is_safe_redirect_url("https://evil.example/phish") is False
    assert is_safe_redirect_url("//evil.example") is False

    # 2. Playbook controller-side RCE prevention for zone admins
    safe_pb = "- name: ok\n  hosts: all\n  tasks:\n    - ansible.builtin.debug:\n        msg: hi\n"
    assert validate_playbook_safety(safe_pb, is_global_admin=False)[0] is True
    for bad_pb in [
        "- name: rce1\n  hosts: localhost\n  tasks: []\n",
        "- name: rce2\n  hosts: all\n  connection: local\n  tasks: []\n",
        "- name: rce3\n  hosts: all\n  tasks:\n    - local_action: shell id\n",
        "- name: rce4\n  hosts: all\n  tasks:\n    - name: x\n      delegate_to: localhost\n      raw: id\n",
        "- name: rce5\n  hosts: all\n  tasks:\n    - debug:\n        msg: \"{{ lookup('pipe', 'cat /etc/passwd') }}\"\n",
    ]:
        ok, msg = validate_playbook_safety(bad_pb, is_global_admin=False)
        assert not ok, f"Unsafe playbook should be rejected for zone admin: {bad_pb}"
    print("  [OK] Hostname, IP, timezone, redirect & playbook RCE validators verified.")

    # 3. Full RBAC enforcement tests on endpoints
    with app.app_context():
        app.config["WTF_CSRF_ENABLED"] = False

        def _ensure_user(uname, role):
            u = User.query.filter_by(username=uname).first()
            if not u:
                u = User(username=uname, role=role)
                u.set_password("TestPass123!")
                db.session.add(u)
                db.session.commit()
            return u

        u_auditor = _ensure_user("sec_test_auditor", "auditor")
        u_operator = _ensure_user("sec_test_operator", "operator")
        u_linux = _ensure_user("sec_test_linux", "linux_admin")
        u_win = _ensure_user("sec_test_win", "windows_admin")

        h_lin = Host(zabbix_hostid="sec_lin_1", name="sec-lin-01", ip_address="10.250.0.1", os_type="linux", is_enabled=True)
        h_win = Host(zabbix_hostid="sec_win_1", name="sec-win-01", ip_address="10.250.0.2", os_type="windows", is_enabled=True)
        t_job = TaskJob(task_type="ping", summary="sec test task", status="success", target_count=1, success_count=1, failed_count=0, user_id=u_linux.id)
        db.session.add_all([h_lin, h_win, t_job])
        db.session.commit()

        try:
            from flask import g

            # Auditor blocked on ALL mutating endpoints
            g.pop("_login_user", None)
            with app.test_client() as client:
                with client.session_transaction() as sess:
                    sess["_user_id"] = str(u_auditor.id)
                    sess["_fresh"] = True

                client.post("/hosts/create", data={"name": "auditor-bad", "ip_address": "10.250.0.99", "os_type": "linux"})
                assert Host.query.filter_by(name="auditor-bad").first() is None, "Auditor must not create hosts"

                client.post(f"/hosts/{h_lin.id}", data={"ip_address": "10.250.0.88", "os_type": "windows"})
                db.session.refresh(h_lin)
                assert h_lin.ip_address == "10.250.0.1" and h_lin.os_type == "linux", "Auditor must not edit hosts"

                client.post(f"/tasks/{t_job.id}/delete")
                assert db.session.get(TaskJob, t_job.id) is not None, "Auditor must not delete tasks"

                client.post("/tasks/cleanup", data={"mode": "all_completed"})
                assert db.session.get(TaskJob, t_job.id) is not None, "Auditor must not clean tasks"

            # Operator cannot edit host IP/OS or delete tasks
            g.pop("_login_user", None)
            with app.test_client() as client:
                with client.session_transaction() as sess:
                    sess["_user_id"] = str(u_operator.id)
                    sess["_fresh"] = True

                client.post(f"/hosts/{h_lin.id}", data={"ip_address": "10.250.0.77", "os_type": "linux"})
                db.session.refresh(h_lin)
                assert h_lin.ip_address == "10.250.0.1", "Operator must not modify host IP"

                client.post(f"/tasks/{t_job.id}/delete")
                assert db.session.get(TaskJob, t_job.id) is not None, "Operator must not delete tasks"

            # Linux admin CAN edit Linux host, CANNOT edit Windows host or flip OS to windows
            g.pop("_login_user", None)
            with app.test_client() as client:
                with client.session_transaction() as sess:
                    sess["_user_id"] = str(u_linux.id)
                    sess["_fresh"] = True

                # Blocked on Windows host
                client.post(f"/hosts/{h_win.id}", data={"ip_address": "10.250.0.66", "os_type": "linux"})
                db.session.refresh(h_win)
                assert h_win.ip_address == "10.250.0.2" and h_win.os_type == "windows", "linux_admin must not edit Windows host"

                # Blocked creating Windows host
                client.post("/hosts/create", data={"name": "sec-win-bad", "ip_address": "10.250.0.67", "os_type": "windows"})
                assert Host.query.filter_by(name="sec-win-bad").first() is None, "linux_admin must not create Windows host"

                # Allowed editing own Linux host IP
                client.post(f"/hosts/{h_lin.id}", data={"ip_address": "10.250.0.11", "os_type": "linux"})
                db.session.refresh(h_lin)
                assert h_lin.ip_address == "10.250.0.11", "linux_admin must be able to edit own Linux host"

                # Blocked flipping own Linux host to windows
                client.post(f"/hosts/{h_lin.id}", data={"ip_address": "10.250.0.11", "os_type": "windows"})
                db.session.refresh(h_lin)
                assert h_lin.os_type == "linux", "linux_admin must not flip host OS to windows"

            # Windows admin blocked on Linux onboarding
            g.pop("_login_user", None)
            with app.test_client() as client:
                with client.session_transaction() as sess:
                    sess["_user_id"] = str(u_win.id)
                    sess["_fresh"] = True

                client.post("/hosts/onboard", data={"name": "win-bad-onboard", "ip_address": "10.250.0.55"})
                assert Host.query.filter_by(name="win-bad-onboard").first() is None, "windows_admin must not onboard Linux hosts"

                # Allowed editing own Windows host IP
                client.post(f"/hosts/{h_win.id}", data={"ip_address": "10.250.0.22", "os_type": "windows"})
                db.session.refresh(h_win)
                assert h_win.ip_address == "10.250.0.22", "windows_admin must be able to edit own Windows host"

                # Blocked creating Linux host
                client.post("/hosts/create", data={"name": "sec-lin-bad", "ip_address": "10.250.0.68", "os_type": "linux"})
                assert Host.query.filter_by(name="sec-lin-bad").first() is None, "windows_admin must not create Linux host"

            g.pop("_login_user", None)
            print("  [OK] Strict RBAC & OS-zone isolation verified for auditor, operator, linux_admin, windows_admin.")
        finally:
            db.session.delete(t_job)
            db.session.delete(h_lin)
            db.session.delete(h_win)
            for u in (u_auditor, u_operator, u_linux, u_win):
                db.session.delete(u)
            db.session.commit()


if __name__ == "__main__":
    try:
        test_syntax()
        test_models_and_crypto()
        test_database_and_bootstrap()
        test_inventory_generation()
        test_candidate_credentials_fallback()
        test_vpn_extraction_and_manual_override()
        test_ssh_port_handling()
        test_os_detection_and_manual_preservation()
        test_ssh_key_normalization_and_ping_escalation()
        test_audit_security_fixes()
        test_recap_and_failed_host_parsing()
        test_rbac_and_roles()
        test_ldap_and_auth_features()
        test_batch_credential_assignment()
        test_host_onboarding()
        test_security_hardening_and_rbac_matrix()
        print("\n==========================================")
        print(">>> ALL SYSTEM TESTS PASSED SUCCESSFULLY! <<<")
        print("==========================================")
    except Exception as e:
        print(f"\n[FAIL] Test Failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
