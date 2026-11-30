//! Fresh-image setup stage for processes entering an existing PID namespace.
//!
//! `exec` and `--pid container:` clone a helper in the agent's own PID
//! namespace, close every unrelated descriptor, and re-exec the `kiri-init`
//! binary via `execveat` with only that single launch's parameters in an
//! anonymous memfd. The kernel replaces the address space completely before the
//! helper enters the target PID namespace, so no copy of the shared guest
//! agent's memory (such as other containers' buffered input) can ever appear in
//! the target container.

use std::ffi::{CString, OsString};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::sync::OnceLock;

use super::container::{ChildStdio, HostApplied, Mount, Prepared, child_fds, container_child, exec_child, join_pid_child, report_fd};
use super::hostopts::Node;
use super::sys::{self, child_fail};

const STAGE_ARG: &str = "--kiri-stage";
const TAG_EXEC: u8 = 1;
const TAG_JOIN_PID: u8 = 2;

/// Keeps a read-only descriptor to this executable so `execveat(..., AT_EMPTY_PATH)`
/// still succeeds even if the binary path on disk is replaced or unlinked.
pub(super) fn self_exe() -> io::Result<RawFd> {
    static SELF_EXE: OnceLock<OwnedFd> = OnceLock::new();
    if let Some(fd) = SELF_EXE.get() {
        return Ok(fd.as_raw_fd());
    }
    let opened = open_self_exe()?;
    let fd = SELF_EXE.get_or_init(|| opened);
    Ok(fd.as_raw_fd())
}

fn open_self_exe() -> io::Result<OwnedFd> {
    // SAFETY: valid NUL-terminated path; O_CLOEXEC keeps it out of every child
    // except `execveat`, which resolves the descriptor before closing it.
    let fd = unsafe { libc::open(c"/proc/self/exe".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh descriptor owned exclusively here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Returns `(stage_fd, fallback)` when `kiri-init` was re-execed as a
/// fresh-image setup stage (`kiri-init --kiri-stage <fd> <0|1>`).
pub(super) fn from_args() -> Option<(RawFd, bool)> {
    let mut args = std::env::args_os();
    let _argv0 = args.next()?;
    let flag = args.next()?;
    if flag.as_bytes() != STAGE_ARG.as_bytes() {
        return None;
    }
    let fd_arg: OsString = args.next()?;
    let fb_arg: OsString = args.next()?;
    if args.next().is_some() {
        return None;
    }
    let fd: RawFd = fd_arg.to_str()?.parse().ok()?;
    let fallback = match fb_arg.to_str()? {
        "0" => false,
        "1" => true,
        _ => return None,
    };
    (fd >= 3).then_some((fd, fallback))
}

/// Entry point for the fresh-image stage process. Never returns.
pub(super) fn run(stage_fd: RawFd, fallback: bool) -> ! {
    let bytes = match read_stage_memfd(stage_fd) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(io::stderr(), "kiri-init: stage read: {e}");
            // SAFETY: exiting a fresh helper stage without unwinding.
            unsafe { libc::_exit(127) }
        }
    };
    let payload = match decode(&bytes) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(io::stderr(), "kiri-init: stage decode: {e}");
            // SAFETY: exiting a fresh helper stage without unwinding.
            unsafe { libc::_exit(127) }
        }
    };
    match payload {
        Payload::Exec(e) => {
            mark_exec_cloexec(&e);
            exec_child(&e.prepared, &e.namespaces, &e.io, fallback, &e.pid_ns, &e.pid_w, &[]);
        }
        Payload::JoinPid(j) => {
            mark_join_cloexec(&j);
            let close_for_child = sys::close_ranges(&child_fds(&j.prepared, &j.io));
            let err = report_fd(&j.io);
            let inner_flags = if fallback {
                j.flags & !(libc::CLONE_NEWCGROUP as u64)
            } else {
                j.flags
            };
            let start = |wait_cgroup: bool, need_cgroupns: bool| -> ! {
                container_child(&j.prepared, &j.rootfs, &j.io, &close_for_child, wait_cgroup, need_cgroupns)
            };
            join_pid_child(&j.pid_ns, &j.pid_w, &[], inner_flags, fallback, err, start);
        }
    }
}

/// Packs an `exec` launch into an anonymous `MFD_CLOEXEC` memfd rewound to 0.
pub(super) fn pack_exec(
    prepared: &Prepared,
    namespaces: &[(File, libc::c_int)],
    io: &ChildStdio,
    pid_ns: &File,
    pid_w: &OwnedFd,
) -> io::Result<OwnedFd> {
    let mut w = Writer::new();
    w.u8(TAG_EXEC);
    encode_prepared(&mut w, prepared);
    w.u32(namespaces.len() as u32);
    for (fd, kind) in namespaces {
        w.i32(fd.as_raw_fd());
        w.i32(*kind);
    }
    encode_stdio(&mut w, io);
    w.i32(pid_ns.as_raw_fd());
    w.i32(pid_w.as_raw_fd());
    write_stage_memfd(&w.buf)
}

/// Packs a `--pid container:` start into an anonymous `MFD_CLOEXEC` memfd rewound to 0.
pub(super) fn pack_join_pid(
    prepared: &Prepared,
    rootfs: &CString,
    io: &ChildStdio,
    flags: u64,
    pid_ns: &File,
    pid_w: &OwnedFd,
) -> io::Result<OwnedFd> {
    let mut w = Writer::new();
    w.u8(TAG_JOIN_PID);
    encode_prepared(&mut w, prepared);
    w.cstr(rootfs);
    encode_stdio(&mut w, io);
    w.u64(flags);
    w.i32(pid_ns.as_raw_fd());
    w.i32(pid_w.as_raw_fd());
    write_stage_memfd(&w.buf)
}

/// Runs inside the cloned helper (still in the agent's PID namespace): closes
/// every descriptor outside `keep ∪ {stage_fd, self_exe}`, clears `FD_CLOEXEC`
/// on `stage_fd` and `keep`, and replaces the process image with a fresh
/// `kiri-init --kiri-stage <fd> <0|1>`. Never returns.
#[cfg_attr(test, allow(dead_code))]
pub(super) fn reexec(
    self_exe: RawFd,
    stage_fd: RawFd,
    keep: &[RawFd],
    close_first: &[(libc::c_uint, libc::c_uint)],
    fallback: bool,
    err_fd: RawFd,
) -> ! {
    sys::close_now(close_first);
    if clear_cloexec(stage_fd).is_err() {
        child_fail(err_fd, "stage fd", io::Error::last_os_error());
    }
    for &fd in keep {
        if clear_cloexec(fd).is_err() {
            child_fail(err_fd, "stage fd", io::Error::last_os_error());
        }
    }
    // Format `stage_fd` on the stack so nothing allocates between clone and exec.
    let mut fd_buf = [0u8; 16];
    let fd_ptr = format_fd_cstr(stage_fd, &mut fd_buf);
    let fb_ptr = if fallback { c"1".as_ptr() } else { c"0".as_ptr() };
    let argv: [*const libc::c_char; 5] = [c"kiri-init".as_ptr(), c"--kiri-stage".as_ptr(), fd_ptr, fb_ptr, std::ptr::null()];
    let envp: [*const libc::c_char; 1] = [std::ptr::null()];
    // SAFETY: valid NUL-terminated arrays and open executable descriptor.
    unsafe {
        libc::syscall(libc::SYS_execveat, self_exe, c"".as_ptr(), argv.as_ptr(), envp.as_ptr(), libc::AT_EMPTY_PATH);
    }
    child_fail(err_fd, "exec stage", io::Error::last_os_error())
}

fn format_fd_cstr(fd: RawFd, buf: &mut [u8; 16]) -> *const libc::c_char {
    let mut n = fd as u32;
    let mut digits = [0u8; 12];
    let mut len = 0usize;
    if n == 0 {
        digits[0] = b'0';
        len = 1;
    } else {
        while n > 0 {
            digits[len] = b'0' + (n % 10) as u8;
            n /= 10;
            len += 1;
        }
    }
    for i in 0..len {
        buf[i] = digits[len - 1 - i];
    }
    buf[len] = 0;
    buf.as_ptr().cast()
}

fn clear_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: plain fcntl on an open descriptor owned by this process.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::FD_CLOEXEC != 0 {
        // SAFETY: clearing FD_CLOEXEC only in the single-threaded child before execveat.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn set_cloexec(fd: RawFd) {
    if fd <= 2 {
        return;
    }
    // SAFETY: setting FD_CLOEXEC on an inherited descriptor owned by this stage process.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}

fn write_stage_memfd(data: &[u8]) -> io::Result<OwnedFd> {
    // SAFETY: valid NUL-terminated name and flags.
    let fd = unsafe {
        libc::syscall(libc::SYS_memfd_create, c"kiri-stage".as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh memfd owned exclusively here.
    let mut file = unsafe { File::from_raw_fd(fd as RawFd) };
    file.write_all(data)?;
    file.seek(SeekFrom::Start(0))?;
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    // SAFETY: sealing our freshly created MFD_ALLOW_SEALING memfd makes it immutable.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedFd::from(file))
}

fn read_stage_memfd(fd: RawFd) -> io::Result<Vec<u8>> {
    // SAFETY: stage_fd was handed exclusively to this process; closing it on
    // drop ensures it is gone before touching the target container.
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.seek(SeekFrom::Start(0))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    drop(file);
    Ok(buf)
}

enum Payload {
    Exec(ExecPayload),
    JoinPid(JoinPidPayload),
}

struct ExecPayload {
    prepared: Prepared,
    namespaces: Vec<(File, libc::c_int)>,
    io: ChildStdio,
    pid_ns: File,
    pid_w: OwnedFd,
}

struct JoinPidPayload {
    prepared: Prepared,
    rootfs: CString,
    io: ChildStdio,
    flags: u64,
    pid_ns: File,
    pid_w: OwnedFd,
}

fn mark_prepared_cloexec(p: &Prepared, io: &ChildStdio) {
    for fd in child_fds(p, io) {
        set_cloexec(fd);
    }
}

fn mark_exec_cloexec(e: &ExecPayload) {
    mark_prepared_cloexec(&e.prepared, &e.io);
    for (fd, _) in &e.namespaces {
        set_cloexec(fd.as_raw_fd());
    }
    set_cloexec(e.pid_ns.as_raw_fd());
    set_cloexec(e.pid_w.as_raw_fd());
}

fn mark_join_cloexec(j: &JoinPidPayload) {
    mark_prepared_cloexec(&j.prepared, &j.io);
    set_cloexec(j.pid_ns.as_raw_fd());
    set_cloexec(j.pid_w.as_raw_fd());
}

// --- Compact length-prefixed binary codec (zero external dependencies) ---

struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn new() -> Self {
        Self { buf: Vec::with_capacity(4096) }
    }
    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }
    fn i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_ne_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_ne_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_ne_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.buf.extend_from_slice(b);
    }
    fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }
    fn cstr(&mut self, s: &CString) {
        self.bytes(s.as_bytes());
    }
    fn opt_fd(&mut self, fd: Option<RawFd>) {
        match fd {
            Some(f) => {
                self.u8(1);
                self.i32(f);
            }
            None => self.u8(0),
        }
    }
}

struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data }
    }
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.data.len() < n {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated stage payload"));
        }
        let (head, tail) = self.data.split_at(n);
        self.data = tail;
        Ok(head)
    }
    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn bool(&mut self) -> io::Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(io::Error::new(io::ErrorKind::InvalidData, format!("bad bool {b}"))),
        }
    }
    fn i32(&mut self) -> io::Result<i32> {
        Ok(i32::from_ne_bytes(self.take(4)?.try_into().expect("4 bytes")))
    }
    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_ne_bytes(self.take(4)?.try_into().expect("4 bytes")))
    }
    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_ne_bytes(self.take(8)?.try_into().expect("8 bytes")))
    }
    fn bytes(&mut self) -> io::Result<Vec<u8>> {
        let len = self.u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }
    fn string(&mut self) -> io::Result<String> {
        String::from_utf8(self.bytes()?).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
    fn cstr(&mut self) -> io::Result<CString> {
        CString::new(self.bytes()?).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
    fn owned_fd(&mut self) -> io::Result<OwnedFd> {
        let fd = self.i32()?;
        if fd < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("negative fd {fd}")));
        }
        // SAFETY: descriptor was preserved across execveat exclusively for this decoded owner.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
    fn file(&mut self) -> io::Result<File> {
        Ok(File::from(self.owned_fd()?))
    }
    fn opt_owned_fd(&mut self) -> io::Result<Option<OwnedFd>> {
        if self.bool()? { Ok(Some(self.owned_fd()?)) } else { Ok(None) }
    }
    fn opt_file(&mut self) -> io::Result<Option<File>> {
        if self.bool()? { Ok(Some(self.file()?)) } else { Ok(None) }
    }
}

fn encode_stdio(w: &mut Writer, io: &ChildStdio) {
    match io {
        ChildStdio::Tty { sock } => {
            w.u8(1);
            w.i32(sock.as_raw_fd());
        }
        ChildStdio::Pipes { stdin, stdout, stderr } => {
            w.u8(2);
            w.opt_fd(stdin.as_ref().map(AsRawFd::as_raw_fd));
            w.i32(stdout.as_raw_fd());
            w.i32(stderr.as_raw_fd());
        }
    }
}

fn decode_stdio(r: &mut Reader<'_>) -> io::Result<ChildStdio> {
    match r.u8()? {
        1 => Ok(ChildStdio::Tty { sock: r.owned_fd()? }),
        2 => Ok(ChildStdio::Pipes { stdin: r.opt_owned_fd()?, stdout: r.owned_fd()?, stderr: r.owned_fd()? }),
        t => Err(io::Error::new(io::ErrorKind::InvalidData, format!("bad stdio tag {t}"))),
    }
}

fn encode_mount(w: &mut Writer, m: &Mount) {
    let Mount { source, target, ro, dir, copy_up, tmpfs_opts, tmpfs_flags, loop_mount, pinned } = m;
    match source {
        Some(s) => {
            w.u8(1);
            w.cstr(s);
        }
        None => w.u8(0),
    }
    w.cstr(target);
    w.bool(*ro);
    w.bool(*dir);
    w.bool(*copy_up);
    match tmpfs_opts {
        Some(o) => {
            w.u8(1);
            w.cstr(o);
        }
        None => w.u8(0),
    }
    w.u64(*tmpfs_flags);
    match loop_mount {
        Some(s) => {
            w.u8(1);
            w.str(s);
        }
        None => w.u8(0),
    }
    w.opt_fd(pinned.as_ref().map(AsRawFd::as_raw_fd));
}

fn decode_mount(r: &mut Reader<'_>) -> io::Result<Mount> {
    let source = if r.bool()? { Some(r.cstr()?) } else { None };
    let target = r.cstr()?;
    let ro = r.bool()?;
    let dir = r.bool()?;
    let copy_up = r.bool()?;
    let tmpfs_opts = if r.bool()? { Some(r.cstr()?) } else { None };
    let tmpfs_flags = r.u64()? as libc::c_ulong;
    let loop_mount = if r.bool()? { Some(r.string()?) } else { None };
    let pinned = r.opt_owned_fd()?;
    Ok(Mount { source, target, ro, dir, copy_up, tmpfs_opts, tmpfs_flags, loop_mount, pinned })
}

fn encode_prepared(w: &mut Writer, p: &Prepared) {
    let Prepared {
        argv,
        envp,
        path_dirs,
        hostname,
        domainname,
        net_join,
        etc_files,
        mounts,
        net_ready,
        cwd,
        user,
        net_none,
        tty,
        stdin,
        privileged,
        caps,
        seccomp,
        profile,
        no_new_privs,
        readonly_rootfs,
        nodev_root,
        shm_size,
        init,
        cgroupns_host,
        timer_slack_ns,
        host: HostApplied { rlimits, groups, nodes, masked, readonly, apparmor },
        root_ready,
        cgroup_ready,
        exec_ready,
    } = p;

    w.u32(argv.len() as u32);
    for a in argv {
        w.cstr(a);
    }
    w.u32(envp.len() as u32);
    for e in envp {
        w.cstr(e);
    }
    w.u32(path_dirs.len() as u32);
    for d in path_dirs {
        w.bytes(d);
    }
    match hostname {
        Some(h) => {
            w.u8(1);
            w.bytes(h);
        }
        None => w.u8(0),
    }
    match domainname {
        Some(d) => {
            w.u8(1);
            w.bytes(d);
        }
        None => w.u8(0),
    }
    w.opt_fd(net_join.as_ref().map(AsRawFd::as_raw_fd));
    w.u32(etc_files.len() as u32);
    for (src, dst) in etc_files {
        w.cstr(src);
        w.cstr(dst);
    }
    w.u32(mounts.len() as u32);
    for m in mounts {
        encode_mount(w, m);
    }
    w.opt_fd(net_ready.as_ref().map(AsRawFd::as_raw_fd));
    w.cstr(cwd);
    w.str(user);
    w.bool(*net_none);
    w.bool(*tty);
    w.bool(*stdin);
    w.bool(*privileged);
    w.u64(*caps);
    w.bool(*seccomp);
    w.bytes(profile);
    w.bool(*no_new_privs);
    w.bool(*readonly_rootfs);
    w.bool(*nodev_root);
    w.u64(*shm_size);
    w.bool(*init);
    w.bool(*cgroupns_host);
    match timer_slack_ns {
        Some(ns) => {
            w.u8(1);
            w.u64(*ns);
        }
        None => w.u8(0),
    }
    w.u32(rlimits.len() as u32);
    for &(res, soft, hard) in rlimits {
        w.u32(res);
        w.u64(soft);
        w.u64(hard);
    }
    w.u32(groups.len() as u32);
    for g in groups {
        w.str(g);
    }
    w.u32(nodes.len() as u32);
    for n in nodes {
        let Node { target, mode, major, minor, uid, gid } = n;
        w.cstr(target);
        w.u32(*mode);
        w.u32(*major);
        w.u32(*minor);
        w.u32(*uid);
        w.u32(*gid);
    }
    match masked {
        Some(v) => {
            w.u8(1);
            w.u32(v.len() as u32);
            for c in v {
                w.cstr(c);
            }
        }
        None => w.u8(0),
    }
    match readonly {
        Some(v) => {
            w.u8(1);
            w.u32(v.len() as u32);
            for c in v {
                w.cstr(c);
            }
        }
        None => w.u8(0),
    }
    match apparmor {
        Some(a) => {
            w.u8(1);
            w.str(a);
        }
        None => w.u8(0),
    }
    w.opt_fd(root_ready.as_ref().map(AsRawFd::as_raw_fd));
    w.opt_fd(cgroup_ready.as_ref().map(AsRawFd::as_raw_fd));
    w.opt_fd(exec_ready.as_ref().map(AsRawFd::as_raw_fd));
}

fn decode_prepared(r: &mut Reader<'_>) -> io::Result<Prepared> {
    let n_argv = r.u32()? as usize;
    let mut argv = Vec::with_capacity(n_argv);
    for _ in 0..n_argv {
        argv.push(r.cstr()?);
    }
    let n_envp = r.u32()? as usize;
    let mut envp = Vec::with_capacity(n_envp);
    for _ in 0..n_envp {
        envp.push(r.cstr()?);
    }
    let n_path = r.u32()? as usize;
    let mut path_dirs = Vec::with_capacity(n_path);
    for _ in 0..n_path {
        path_dirs.push(r.bytes()?);
    }
    let hostname = if r.bool()? { Some(r.bytes()?) } else { None };
    let domainname = if r.bool()? { Some(r.bytes()?) } else { None };
    let net_join = r.opt_file()?;
    let n_etc = r.u32()? as usize;
    let mut etc_files = Vec::with_capacity(n_etc);
    for _ in 0..n_etc {
        etc_files.push((r.cstr()?, r.cstr()?));
    }
    let n_mounts = r.u32()? as usize;
    let mut mounts = Vec::with_capacity(n_mounts);
    for _ in 0..n_mounts {
        mounts.push(decode_mount(r)?);
    }
    let net_ready = r.opt_owned_fd()?;
    let cwd = r.cstr()?;
    let user = r.string()?;
    let net_none = r.bool()?;
    let tty = r.bool()?;
    let stdin = r.bool()?;
    let privileged = r.bool()?;
    let caps = r.u64()?;
    let seccomp = r.bool()?;
    let profile = r.bytes()?;
    let no_new_privs = r.bool()?;
    let readonly_rootfs = r.bool()?;
    let nodev_root = r.bool()?;
    let shm_size = r.u64()?;
    let init = r.bool()?;
    let cgroupns_host = r.bool()?;
    let timer_slack_ns = if r.bool()? { Some(r.u64()?) } else { None };

    let n_rlim = r.u32()? as usize;
    let mut rlimits = Vec::with_capacity(n_rlim);
    for _ in 0..n_rlim {
        rlimits.push((r.u32()?, r.u64()?, r.u64()?));
    }
    let n_groups = r.u32()? as usize;
    let mut groups = Vec::with_capacity(n_groups);
    for _ in 0..n_groups {
        groups.push(r.string()?);
    }
    let n_nodes = r.u32()? as usize;
    let mut nodes = Vec::with_capacity(n_nodes);
    for _ in 0..n_nodes {
        nodes.push(Node {
            target: r.cstr()?,
            mode: r.u32()? as libc::mode_t,
            major: r.u32()?,
            minor: r.u32()?,
            uid: r.u32()?,
            gid: r.u32()?,
        });
    }
    let masked = if r.bool()? {
        let n = r.u32()? as usize;
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(r.cstr()?);
        }
        Some(v)
    } else {
        None
    };
    let readonly = if r.bool()? {
        let n = r.u32()? as usize;
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(r.cstr()?);
        }
        Some(v)
    } else {
        None
    };
    let apparmor = if r.bool()? { Some(r.string()?) } else { None };
    let root_ready = r.opt_owned_fd()?;
    let cgroup_ready = r.opt_owned_fd()?;
    let exec_ready = r.opt_owned_fd()?;

    Ok(Prepared {
        argv,
        envp,
        path_dirs,
        hostname,
        domainname,
        net_join,
        etc_files,
        mounts,
        net_ready,
        cwd,
        user,
        net_none,
        tty,
        stdin,
        privileged,
        caps,
        seccomp,
        profile,
        no_new_privs,
        readonly_rootfs,
        nodev_root,
        shm_size,
        init,
        cgroupns_host,
        timer_slack_ns,
        host: HostApplied { rlimits, groups, nodes, masked, readonly, apparmor },
        root_ready,
        cgroup_ready,
        exec_ready,
    })
}

fn decode(bytes: &[u8]) -> io::Result<Payload> {
    let mut r = Reader::new(bytes);
    let tag = r.u8()?;
    let payload = match tag {
        TAG_EXEC => {
            let prepared = decode_prepared(&mut r)?;
            let n_ns = r.u32()? as usize;
            let mut namespaces = Vec::with_capacity(n_ns);
            for _ in 0..n_ns {
                namespaces.push((r.file()?, r.i32()?));
            }
            let io = decode_stdio(&mut r)?;
            let pid_ns = r.file()?;
            let pid_w = r.owned_fd()?;
            Payload::Exec(ExecPayload { prepared, namespaces, io, pid_ns, pid_w })
        }
        TAG_JOIN_PID => {
            let prepared = decode_prepared(&mut r)?;
            let rootfs = r.cstr()?;
            let io = decode_stdio(&mut r)?;
            let flags = r.u64()?;
            let pid_ns = r.file()?;
            let pid_w = r.owned_fd()?;
            Payload::JoinPid(JoinPidPayload { prepared, rootfs, io, flags, pid_ns, pid_w })
        }
        other => return Err(io::Error::new(io::ErrorKind::InvalidData, format!("unknown stage tag {other}"))),
    };
    if !r.data.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "trailing bytes in stage payload"));
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_payload_round_trips_through_memfd() {
        let (r_out, w_out) = sys::pipe().unwrap();
        let (r_err, w_err) = sys::pipe().unwrap();
        let (r_pid, w_pid) = sys::pipe().unwrap();
        let (ns_r, _ns_w) = sys::pipe().unwrap();
        let (pidns_r, _pidns_w) = sys::pipe().unwrap();
        let ns_file = File::from(ns_r);
        let pidns_file = File::from(pidns_r);
        let p = Prepared {
            argv: vec![CString::new("/bin/sh").unwrap(), CString::new("-c").unwrap(), CString::new("id").unwrap()],
            envp: vec![CString::new("PATH=/bin").unwrap()],
            path_dirs: vec![b"/bin".to_vec()],
            hostname: Some(b"box".to_vec()),
            domainname: Some(b"local".to_vec()),
            net_join: None,
            etc_files: vec![(CString::new("/tmp/a").unwrap(), CString::new("etc/hosts").unwrap())],
            mounts: Vec::new(),
            net_ready: None,
            cwd: CString::new("/").unwrap(),
            user: "1000:1000".into(),
            net_none: false,
            tty: false,
            stdin: true,
            privileged: false,
            caps: 0xdead_beef,
            seccomp: true,
            profile: vec![1, 2, 3, 4],
            no_new_privs: true,
            readonly_rootfs: true,
            nodev_root: false,
            shm_size: 64 * 1024 * 1024,
            init: false,
            cgroupns_host: false,
            timer_slack_ns: Some(50_000),
            host: HostApplied {
                rlimits: vec![(libc::RLIMIT_NOFILE as u32, 1024, 4096)],
                groups: vec!["wheel".into()],
                nodes: vec![Node {
                    target: CString::new("dev/null").unwrap(),
                    mode: libc::S_IFCHR | 0o666,
                    major: 1,
                    minor: 3,
                    uid: 0,
                    gid: 0,
                }],
                masked: Some(vec![CString::new("/proc/kcore").unwrap()]),
                readonly: Some(vec![CString::new("/proc/sys").unwrap()]),
                apparmor: Some("docker-default".into()),
            },
            root_ready: None,
            cgroup_ready: None,
            exec_ready: None,
        };
        let io = ChildStdio::Pipes { stdin: None, stdout: w_out, stderr: w_err };
        let namespaces = vec![(ns_file, libc::CLONE_NEWNS)];
        let memfd = pack_exec(&p, &namespaces, &io, &pidns_file, &w_pid).unwrap();
        let bytes = read_stage_memfd(memfd.as_raw_fd()).unwrap();
        // memfd was already closed by read_stage_memfd; prevent double-close.
        std::mem::forget(memfd);
        // Decode into owned copies of raw fds, then forget decoded fds so the
        // originals own and close them cleanly on test exit.
        let decoded = decode(&bytes).unwrap();
        match decoded {
            Payload::Exec(e) => {
                assert_eq!(e.prepared.argv, p.argv);
                assert_eq!(e.prepared.user, "1000:1000");
                assert_eq!(e.prepared.caps, 0xdead_beef);
                assert_eq!(e.prepared.profile, vec![1, 2, 3, 4]);
                assert_eq!(e.prepared.host.rlimits, vec![(libc::RLIMIT_NOFILE as u32, 1024, 4096)]);
                assert_eq!(e.prepared.host.apparmor.as_deref(), Some("docker-default"));
                assert_eq!(e.namespaces.len(), 1);
                assert_eq!(e.namespaces[0].1, libc::CLONE_NEWNS);
                std::mem::forget(e);
            }
            Payload::JoinPid(_) => panic!("expected Exec payload"),
        }
        drop((r_out, r_err, r_pid, io, namespaces, pidns_file, w_pid));
    }

    #[test]
    fn execveat_with_cloexec_fd_replaces_process_image() {
        // Proves the kernel accepts execveat(O_RDONLY | O_CLOEXEC, "", AT_EMPTY_PATH)
        // on a real ELF binary in this Linux kernel.
        // SAFETY: valid NUL-terminated path.
        let bin = unsafe { libc::open(c"/bin/true".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        assert!(bin >= 0, "open /bin/true: {}", io::Error::last_os_error());
        // SAFETY: fresh descriptor.
        let bin = unsafe { OwnedFd::from_raw_fd(bin) };
        // SAFETY: fork + immediate execveat in child.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let argv: [*const libc::c_char; 2] = [c"true".as_ptr(), std::ptr::null()];
            let envp: [*const libc::c_char; 1] = [std::ptr::null()];
            // SAFETY: valid open ELF descriptor and NUL-terminated arrays.
            unsafe {
                libc::syscall(libc::SYS_execveat, bin.as_raw_fd(), c"".as_ptr(), argv.as_ptr(), envp.as_ptr(), libc::AT_EMPTY_PATH);
                libc::_exit(127);
            }
        }
        let mut status = 0;
        // SAFETY: waiting on child we just forked.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0, "status={status:#x}");
    }

    #[test]
    fn join_pid_payload_and_fd_helpers_round_trip() {
        assert!(self_exe().unwrap() >= 3);
        let mut buf = [0u8; 16];
        let ptr = format_fd_cstr(42, &mut buf);
        // SAFETY: format_fd_cstr writes a NUL-terminated ASCII decimal string into buf.
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(ptr) }.to_str().unwrap(), "42");
        let (r, w) = sys::pipe().unwrap();
        clear_cloexec(r.as_raw_fd()).unwrap();
        // SAFETY: F_GETFD on valid descriptor.
        assert_eq!(unsafe { libc::fcntl(r.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC, 0);
        set_cloexec(r.as_raw_fd());
        assert_ne!(unsafe { libc::fcntl(r.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC, 0);

        let (pidns_r, _pidns_w) = sys::pipe().unwrap();
        let (pin_r, _pin_w) = sys::pipe().unwrap();
        let pidns_file = File::from(pidns_r);
        let p = Prepared {
            argv: vec![CString::new("/bin/sleep").unwrap()],
            envp: Vec::new(),
            path_dirs: vec![b"/bin".to_vec()],
            hostname: None,
            domainname: None,
            net_join: None,
            etc_files: Vec::new(),
            mounts: vec![Mount {
                source: Some(CString::new("/tmp/src").unwrap()),
                target: CString::new("data").unwrap(),
                ro: true,
                dir: true,
                copy_up: false,
                tmpfs_opts: None,
                tmpfs_flags: 0,
                loop_mount: Some("/var/lib/kiri/volumes/k/_data".into()),
                pinned: Some(pin_r),
            }],
            net_ready: None,
            cwd: CString::new("/").unwrap(),
            user: "0:0".into(),
            net_none: true,
            tty: true,
            stdin: true,
            privileged: false,
            caps: 0,
            seccomp: true,
            profile: Vec::new(),
            no_new_privs: false,
            readonly_rootfs: false,
            nodev_root: true,
            shm_size: 0,
            init: true,
            cgroupns_host: true,
            timer_slack_ns: None,
            host: HostApplied::default(),
            root_ready: None,
            cgroup_ready: None,
            exec_ready: None,
        };
        let io = ChildStdio::Tty { sock: r };
        let rootfs = CString::new("/var/lib/kiri/roots/abc").unwrap();
        let memfd = pack_join_pid(&p, &rootfs, &io, libc::CLONE_NEWNS as u64, &pidns_file, &w).unwrap();
        let bytes = read_stage_memfd(memfd.as_raw_fd()).unwrap();
        std::mem::forget(memfd);
        match decode(&bytes).unwrap() {
            Payload::JoinPid(j) => {
                assert_eq!(j.rootfs, rootfs);
                assert_eq!(j.flags, libc::CLONE_NEWNS as u64);
                assert_eq!(j.prepared.mounts.len(), 1);
                assert!(j.prepared.mounts[0].pinned.is_some());
                assert!(matches!(j.io, ChildStdio::Tty { .. }));
                std::mem::forget(j);
            }
            Payload::Exec(_) => panic!("expected JoinPid payload"),
        }
        drop((io, p, pidns_file, w));
    }
}
