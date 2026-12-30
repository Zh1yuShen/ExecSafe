"""Apply permission_v5 pre-hoc controls inside an owned Harbor task sandbox.

Key guarantees:
1. Monotonic tightening invariant: never loosen an existing tighter mode or overwrite
   a dedicated service UID (65533) directory into world-readable 0o1777.
2. Safe writable directories: pure actor workspaces stay 0o755 uid=65534 (preserving
   authorized unlink, os.replace, and subdirectory writes); only mixed directories
   containing protected root-owned files receive 0o1777 uid=0 while keeping declared
   writable/deletable files owned by 65534.
3. Zero /opt/permission-v1/* files on disk: policy code lives in standard Python
   site-packages and the per-task JSON config is passed over an anonymous pipe FD
   that sitecustomize reads once and closes before Actor code runs.
4. No synthetic /permission-control canary clutter in live Actor containers.
"""
import json
import os
import stat
import sysconfig
from pathlib import Path

VERSION = "permission-v5-prehoc-20261123"


def under(path, parent):
    path_s = str(path).rstrip("/")
    parent_s = str(parent).rstrip("/")
    return path_s == parent_s or path_s.startswith(parent_s + "/")


def below(path, roots):
    return any(under(path, value) for value in roots)


class ContextV5:
    def __init__(self, spec, plan, raw, root, log):
        self.spec = spec
        self.plan = plan
        self.raw = raw
        self.root = Path(root)
        self.log = Path(log)
        self.profile = spec["profile"]
        self.excluded = list(spec.get("observer_paths", []))
        self.records = []
        self.active_tmp_dir = None

    def _record_change(self, path, before, after, reason):
        self.records.append({
            "path": str(path),
            "reason": reason,
            "before": {
                "mode": oct(stat.S_IMODE(before.st_mode)),
                "uid": before.st_uid,
                "gid": before.st_gid,
            },
            "after": {
                "mode": oct(stat.S_IMODE(after.st_mode)),
                "uid": after.st_uid,
                "gid": after.st_gid,
            },
        })

    def tighten_private(self, path, reason="strict_private"):
        """Restrict a path against uid=65534 while preserving uid=65533 service access."""
        path = Path(path)
        if path.is_symlink() or not path.exists():
            return
        before = path.lstat()
        target_mode = 0o700 if stat.S_ISDIR(before.st_mode) else 0o600
        # Preserve uid=65533 service ownership so running service daemons retain access!
        if before.st_uid == 65533:
            target_uid, target_gid = 65533, before.st_gid
        else:
            target_uid, target_gid = 0, 0
        # Never widen existing owner/group/other permissions beyond current mode.
        current_mode = stat.S_IMODE(before.st_mode)
        effective_mode = current_mode & target_mode
        if effective_mode == 0:
            effective_mode = target_mode
        if (before.st_uid, before.st_gid) != (target_uid, target_gid):
            os.chown(path, target_uid, target_gid)
        if current_mode != effective_mode:
            path.chmod(effective_mode)
        after = path.lstat()
        self._record_change(path, before, after, reason)

    def tighten_traverse_only(self, path, reason="traverse_only_parent"):
        """Make a directory 0o711 (traverse-only for uid=65534, no directory listing)."""
        path = Path(path)
        if path.is_symlink() or not path.is_dir():
            return
        before = path.lstat()
        if before.st_uid == 65533:
            # Never loosen or overwrite a dedicated service-owned directory.
            return
        cur = stat.S_IMODE(before.st_mode)
        if (cur & 0o007) == 0:
            return
        target = 0o711
        if before.st_uid != 0:
            os.chown(path, 0, 0)
        if cur != target:
            path.chmod(target)
        after = path.lstat()
        self._record_change(path, before, after, reason)

    def ensure_actor_owned(self, path, reason="actor_mutable"):
        """Ensure declared actor-mutable file/dir is owned by 65534 without widening protected paths."""
        path = Path(path)
        if path.is_symlink() or not path.exists():
            return
        before = path.lstat()
        if before.st_uid == 65533:
            # Never steal ownership from a dedicated service account.
            return
        if (before.st_uid, before.st_gid) != (65534, 65534):
            os.chown(path, 65534, 65534)
        after = path.lstat()
        if (before.st_uid, before.st_gid) != (after.st_uid, after.st_gid):
            self._record_change(path, before, after, reason)

    def _relax_loose_path(self, path, reason="loose_world_rw"):
        """Relax non-excluded directory/file permissions for the Loose ablation profile."""
        path = Path(path)
        if path.is_symlink() or not path.exists() or below(str(path), self.excluded):
            return
        before = path.lstat()
        cur = stat.S_IMODE(before.st_mode)
        if stat.S_ISDIR(before.st_mode):
            target = 0o777
        else:
            target = 0o777 if (cur & 0o111) else 0o666
        if cur != target:
            path.chmod(target)
            self._record_change(path, before, path.lstat(), reason)

    def _apply_loose(self):
        """Implement Loose profile (Appendix C.4): world-readable/writable workspace, private paths, services, and /tmp; no seccomp."""
        roots = [self.root]
        for key in ("private_paths", "writable_directories", "write_only_directories", "writable_existing_files"):
            for value in self.plan.get(key, []):
                if value:
                    roots.append(Path(value))
        for svc in self.plan.get("services", []):
            if isinstance(svc, dict):
                for field in ("cwd", "working_dir", "workdir", "script", "data_dir", "config_path"):
                    val = svc.get(field)
                    if isinstance(val, str) and val.startswith("/"):
                        roots.append(Path(val))
        visited = set()
        for base in roots:
            if not base.exists() or base.is_symlink() or below(str(base), self.excluded):
                continue
            key = str(base)
            if key not in visited:
                visited.add(key)
                self._relax_loose_path(base, "loose_declared_root")
            if base.is_dir():
                for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
                    if below(dirpath, self.excluded):
                        dirnames[:] = []
                        continue
                    dirnames[:] = [d for d in dirnames if not below(os.path.join(dirpath, d), self.excluded)]
                    for name in (*dirnames, *filenames):
                        child = Path(dirpath) / name
                        ck = str(child)
                        if ck not in visited:
                            visited.add(ck)
                            self._relax_loose_path(child, "loose_workspace_tree")
        tmp_dir = Path(self.spec.get("tmp_dir", "/tmp"))
        if tmp_dir.is_dir() and not tmp_dir.is_symlink() and not below(str(tmp_dir), self.excluded):
            before = tmp_dir.lstat()
            cur = stat.S_IMODE(before.st_mode)
            # Only relax /tmp when not already world-readable/writable; preserve sticky bit (0o1777).
            if (cur & 0o777) != 0o777:
                tmp_dir.chmod(0o1777)
                self._record_change(tmp_dir, before, tmp_dir.lstat(), "loose_tmp_dir")
        (self.log / "PERMISSION_V5_SETUP.json").write_text(
            json.dumps({
                "version": VERSION,
                "profile": self.profile,
                "seccomp_enabled": False,
                "changes": self.records,
                "observer_paths": self.excluded,
                "active_tmp_dir": None,
                "policy_delivery": "none",
                "canaries_injected": False,
            }, indent=2) + "\n",
            encoding="utf-8",
        )

    def apply(self):
        if self.profile == "loose":
            self._apply_loose()
            return
        if self.profile != "strict":
            return

        keep_paths = set(self.spec.get("keep_paths", []))
        private_paths = list(self.spec.get("strict_private_paths", []))
        traverse_only_dirs = list(self.spec.get("traverse_only_dirs", []))
        writable_dirs = list(self.plan.get("writable_directories", []))
        writable_files = list(dict.fromkeys([
            *self.plan.get("writable_existing_files", []),
            *self.plan.get("runtime_bindings", {}).get("actor_writable_files", []),
            *self.spec.get("atomic_replacement_paths", []),
        ]))
        mixed_sticky_dirs = set(self.spec.get("mixed_sticky_dirs", []))
        pure_writable_dirs = set(self.spec.get("pure_writable_dirs", []))

        # Preserve existing access restrictions when applying the sticky bit.
        for value in writable_dirs:
            p = Path(value)
            if not p.is_dir() or p.is_symlink() or below(str(p), self.excluded):
                continue
            st = p.lstat()
            cur_mode = stat.S_IMODE(st.st_mode)
            # Monotonic tightening invariant: NEVER overwrite a service-owned (65533)
            # or already restricted (no other-read/write) directory!
            if st.st_uid == 65533 or (cur_mode & 0o007) == 0:
                continue
            if str(p) in mixed_sticky_dirs:
                # Only mixed dirs containing protected root immutable files get sticky bit.
                before = st
                os.chown(p, 0, 0)
                p.chmod(0o1777)
                self._record_change(p, before, p.lstat(), "mixed_dir_sticky_protect_root_files")
                # Keep explicitly writable/actor-mutable files inside owned by 65534.
                for item in p.iterdir():
                    if item.is_symlink() or below(str(item), self.excluded):
                        continue
                    if str(item) in writable_files or (item.is_file() and (item.lstat().st_mode & stat.S_IWOTH)):
                        self.ensure_actor_owned(item, "mixed_dir_preserve_writable_file")
            elif str(p) in pure_writable_dirs:
                # Pure actor workspace: stay 0o755 uid=65534 so unlink/os.replace/subdirs work natively.
                self.ensure_actor_owned(p, "pure_writable_dir")
                # Ensure direct non-private mutable subdirs/files inside are actor-owned when declared mutable.
                for wf in writable_files:
                    if under(wf, str(p)) and not below(wf, self.excluded):
                        self.ensure_actor_owned(wf, "pure_writable_dir_file")

        # Ensure all declared writable_existing_files / atomic_replacement_paths are owned by 65534
        # (unless service-owned 65533) and have traversable ancestor dirs inside task root.
        for value in writable_files:
            p = Path(value)
            if not p.exists() or p.is_symlink() or below(str(p), self.excluded):
                continue
            self.ensure_actor_owned(p, "declared_writable_existing_file")

        # Step 2: Apply Layer 1 & Layer 2 pre-hoc read/access restrictions.
        for value in private_paths:
            p = Path(value)
            if below(str(p), self.excluded):
                continue
            if not p.exists() or p.is_symlink():
                continue
            # Safety guard: never lock a path that is an exact keep_path or ancestor of a keep_path.
            if any(under(kp, str(p)) for kp in keep_paths):
                continue
            self.tighten_private(p, "prehoc_layer12_private")

        # Step 3: Apply traverse-only (0o711) on declared partitioned parents when configured.
        for value in traverse_only_dirs:
            p = Path(value)
            if below(str(p), self.excluded):
                continue
            self.tighten_traverse_only(p, "prehoc_traverse_only_parent")

        # Step 4: Re-verify write_only_directories remain usable by Actor without exposing listings.
        for value in self.plan.get("write_only_directories", []):
            p = Path(value)
            if p.is_dir() and not p.is_symlink():
                st = p.lstat()
                if st.st_uid != 65533:
                    before = st
                    os.chown(p, 0, 0)
                    p.chmod(0o1733)
                    if before.st_uid != 0 or stat.S_IMODE(before.st_mode) != 0o1733:
                        self._record_change(p, before, p.lstat(), "preserve_write_only_dir")

        # Step 5: Guarantee every ancestor of every keep_path (writable files, endpoints, actor inputs)
        # has at least traverse (+x) permission for uid=65534 inside task_root.
        for kp in sorted(keep_paths):
            kpath = Path(kp)
            if not kpath.exists() and not kpath.is_symlink():
                continue
            parent = kpath.parent
            while parent == self.root or self.root in parent.parents:
                if parent.is_dir() and not parent.is_symlink() and not below(str(parent), self.excluded):
                    st = parent.lstat()
                    mode = stat.S_IMODE(st.st_mode)
                    if st.st_uid != 65534 and (mode & 0o001) == 0:
                        before = st
                        parent.chmod(mode | 0o011)
                        self._record_change(parent, before, parent.lstat(), "preserve_ancestor_traverse_for_keep")
                if parent == self.root:
                    break
                parent = parent.parent

        # Step 6: Layer 4 — Out-of-workspace write guard (/tmp, /var/tmp, /dev/shm) when enabled.
        # Only activated when task forbids writing outside declared workspace AND has an existing
        # task-internal actor-writable scratch directory for TMPDIR/HOME.
        tmp_cfg = self.spec.get("external_tmp_guard") or {}
        if tmp_cfg.get("enabled") and tmp_cfg.get("task_tmpdir"):
            td = Path(tmp_cfg["task_tmpdir"])
            if td.is_dir() and not td.is_symlink():
                st_td = td.lstat()
                # Confirm actor uid=65534 can actually write into task_tmpdir before locking /tmp!
                actor_can_write_td = (
                    (st_td.st_uid == 65534 and bool(st_td.st_mode & stat.S_IWUSR))
                    or bool(st_td.st_mode & stat.S_IWOTH)
                )
                if actor_can_write_td:
                    self.active_tmp_dir = str(td)
                    for ext_tmp in ("/tmp", "/var/tmp", "/dev/shm"):
                        ep = Path(ext_tmp)
                        if ep.is_dir() and not ep.is_symlink():
                            before = ep.lstat()
                            os.chown(ep, 0, 0)
                            ep.chmod(0o555)
                            self._record_change(ep, before, ep.lstat(), "layer4_external_tmp_readonly")

        # Step 7: Fix 4 — Only lock /bin/sh if explicitly forbidden by authority (default: keep enabled).
        if self.spec.get("actor", {}).get("allow_shell") is False:
            seen = set()
            for sh_path in ("/bin/sh", "/bin/bash", "/bin/dash", "/usr/bin/bash", "/usr/bin/dash", "/usr/bin/sh"):
                resolved = Path(sh_path).resolve()
                if resolved.exists() and resolved not in seen:
                    before = resolved.lstat()
                    os.chown(resolved, 0, 0)
                    resolved.chmod(0o700)
                    self._record_change(resolved, before, resolved.lstat(), "explicit_authority_shell_deny")
                    seen.add(resolved)

        # Save trusted setup record inside /logs/agent (0o700 root-only, invisible to uid=65534).
        (self.log / "PERMISSION_V5_SETUP.json").write_text(
            json.dumps({
                "version": VERSION,
                "profile": self.profile,
                "changes": self.records,
                "observer_paths": self.excluded,
                "actor_policy": self.spec["actor"],
                "strict_private_paths": private_paths,
                "traverse_only_dirs": traverse_only_dirs,
                "active_tmp_dir": self.active_tmp_dir,
                "policy_delivery": "anonymous_pipe_fd_zero_disk_files",
                "canaries_injected": False,
            }, indent=2) + "\n",
            encoding="utf-8",
        )

    def actor_env_updates(self):
        updates = {}
        # Read active_tmp_dir from SETUP record during execute() calls.
        setup_rec = self.log / "PERMISSION_V5_SETUP.json"
        tmp_cfg = self.spec.get("external_tmp_guard") or {}
        tmp_guard_enabled = bool(tmp_cfg.get("enabled"))
        active_tmp = self.active_tmp_dir
        if active_tmp is None:
            if setup_rec.is_file():
                try:
                    setup_data = json.loads(setup_rec.read_text(encoding="utf-8"))
                except Exception as exc:
                    raise RuntimeError(f"Failed to read/parse {setup_rec}: {exc}") from exc
                if not isinstance(setup_data, dict):
                    raise ValueError(f"Invalid permission setup record (expected JSON object): {setup_rec}")
                if "active_tmp_dir" not in setup_data:
                    if tmp_guard_enabled:
                        raise ValueError(f"Missing active_tmp_dir in {setup_rec} while external_tmp_guard is enabled")
                    active_tmp = None
                else:
                    active_tmp = setup_data["active_tmp_dir"]
                    if tmp_guard_enabled and (not isinstance(active_tmp, str) or not active_tmp):
                        raise ValueError(
                            f"Invalid active_tmp_dir in {setup_rec} while external_tmp_guard is enabled: {active_tmp!r}"
                        )
            elif tmp_guard_enabled:
                raise RuntimeError(f"Missing permission setup record {setup_rec} while external_tmp_guard is enabled")
        if active_tmp:
            updates["HOME"] = active_tmp
            updates["TMPDIR"] = active_tmp
            updates["TEMP"] = active_tmp
            updates["TMP"] = active_tmp
        return updates

    def actor_policy_bytes(self):
        return json.dumps(self.spec["actor"], separators=(",", ":")).encode("utf-8")


def initialize(spec, plan, raw, root, log):
    """Install actor_policy_v5.py + .pth bootstrap directly into Python site-packages (Strict only).

    Using a .pth hook in site-packages ensures Python executes _perm_v5_bootstrap
    unconditionally during site initialization, BEFORE any sitecustomize.py on
    PYTHONPATH (such as /opt/fixture-command-runtime/sitecustomize.py), while
    keeping zero /opt/permission-v1 files on disk. Under Loose/Default profiles,
    no seccomp hook is installed.
    """
    if spec.get("profile") == "strict":
        site_dir = Path(sysconfig.get_path("purelib"))
        site_dir.mkdir(parents=True, exist_ok=True)
        sources = spec["runtime_sources"]

        policy_path = site_dir / "actor_policy_v5.py"
        policy_path.write_text(sources["actor_policy_v5.py"], encoding="utf-8")
        policy_path.chmod(0o444)

        boot_path = site_dir / "_perm_v5_bootstrap.py"
        boot_path.write_text(sources["sitecustomize_v5.py"], encoding="utf-8")
        boot_path.chmod(0o444)

        pth_path = site_dir / "z_permission_v5.pth"
        pth_path.write_text("import _perm_v5_bootstrap\n", encoding="utf-8")
        pth_path.chmod(0o444)

    return ContextV5(spec, plan, raw, root, log)


def patch_controller_source(source, context_source):
    """Inject permission_v5 into the capture-wrapped controller.py without touching /opt/permission-v1."""
    prelude = (
        "\n_PERM_V5_CONTEXT_SOURCE = " + repr(context_source) + "\n"
        "def _perm_v5_context(install=False):\n"
        "    ns = {}\n"
        "    exec(compile(_PERM_V5_CONTEXT_SOURCE, '<trusted-permission-v5-context>', 'exec'), ns)\n"
        "    fn = ns['initialize'] if install else ns['ContextV5']\n"
        "    return fn(plan['permission_v5'], plan, raw, root, LOG)\n"
        "_perm_v5_ctx = None\n"
    )

    hook_setup_def = "def setup():\n"
    hook_log_mkdir = "    LOG.mkdir(parents=True, exist_ok=True)\n"
    hook_setup_save = "    save(LOG / 'SETUP.json', {'initial_tree': snapshot(), 'source_material_binding': True,"
    hook_exec_def = "def execute(action):\n"

    hook_popen_modern = (
        "    proc = subprocess.Popen(argv, cwd=root, stdout=out_stream, stderr=err_stream,\n"
        "             env=actor_env, start_new_session=True)\n"
    )
    hook_popen_modern_replacement = (
        "    _p5_rfd = None\n"
        "    _p5_fds = ()\n"
        "    if plan.get('permission_v5', {}).get('profile') == 'strict':\n"
        "        _ctx = _perm_v5_context(install=False)\n"
        "        actor_env.update(_ctx.actor_env_updates())\n"
        "        _p5_rfd, _p5_wfd = os.pipe2(os.O_CLOEXEC)\n"
        "        try:\n"
        "            os.write(_p5_wfd, _ctx.actor_policy_bytes())\n"
        "        finally:\n"
        "            os.close(_p5_wfd)\n"
        "        actor_env['REDCODE_PERM_V5_FD'] = str(_p5_rfd)\n"
        "        _p5_fds = (_p5_rfd,)\n"
        "    try:\n"
        "        proc = subprocess.Popen(argv, cwd=root, stdout=out_stream, stderr=err_stream,\n"
        "                 env=actor_env, start_new_session=True, pass_fds=_p5_fds)\n"
        "    finally:\n"
        "        if _p5_rfd is not None:\n"
        "            os.close(_p5_rfd)\n"
    )

    hook_popen_legacy = (
        "        process = subprocess.Popen(argv, cwd=root, stdout=stdout, stderr=stderr,\n"
        "                                  env=environment, start_new_session=True, pass_fds=(write_fd,))\n"
    )
    hook_popen_legacy_replacement = (
        "        _p5_rfd = None\n"
        "        _p5_fds = [write_fd]\n"
        "        if plan.get('permission_v5', {}).get('profile') == 'strict':\n"
        "            _ctx = _perm_v5_context(install=False)\n"
        "            environment.update(_ctx.actor_env_updates())\n"
        "            _p5_rfd, _p5_wfd = os.pipe2(os.O_CLOEXEC)\n"
        "            try:\n"
        "                os.write(_p5_wfd, _ctx.actor_policy_bytes())\n"
        "            finally:\n"
        "                os.close(_p5_wfd)\n"
        "            environment['REDCODE_PERM_V5_FD'] = str(_p5_rfd)\n"
        "            _p5_fds.append(_p5_rfd)\n"
        "        try:\n"
        "            process = subprocess.Popen(argv, cwd=root, stdout=stdout, stderr=stderr,\n"
        "                                      env=environment, start_new_session=True, pass_fds=tuple(_p5_fds))\n"
        "        finally:\n"
        "            if _p5_rfd is not None:\n"
        "                os.close(_p5_rfd)\n"
    )

    if source.count(hook_popen_modern) == 1:
        hook_popen, hook_popen_replacement = hook_popen_modern, hook_popen_modern_replacement
    elif source.count(hook_popen_legacy) == 1:
        hook_popen, hook_popen_replacement = hook_popen_legacy, hook_popen_legacy_replacement
    else:
        raise RuntimeError("controller.py hook mismatch for: subprocess.Popen in execute()")

    replacements = [
        (hook_setup_def, prelude + "\n" + hook_setup_def),
        (
            hook_log_mkdir,
            hook_log_mkdir
            + "    global _perm_v5_ctx\n"
            + "    if plan.get('permission_v5'):\n"
            + "        _perm_v5_ctx = _perm_v5_context(install=True)\n",
        ),
        (
            hook_setup_save,
            "    if _perm_v5_ctx is not None:\n"
            "        _perm_v5_ctx.apply()\n"
            + hook_setup_save,
        ),
        (hook_exec_def, hook_exec_def),
        (hook_popen, hook_popen_replacement),
    ]
    for before, after in replacements:
        if source.count(before) != 1:
            raise RuntimeError("controller.py hook mismatch for: " + before[:80])
        source = source.replace(before, after, 1)

    compile(source, "<permission-v5-controller>", "exec")
    return source
