const std = @import("std");
const builtin = @import("builtin");
pub const c = std.c;

const SigHandler = ?*align(1) const fn (c_int) callconv(.c) void;
extern "c" fn time(tloc: ?*i64) i64;
extern "c" fn signal(signum: c_int, handler: SigHandler) SigHandler;
extern "c" fn ferror(stream: *c.FILE) c_int;
extern "c" fn fseek(stream: *c.FILE, offset: c_long, whence: c_int) c_int;
extern "c" fn ftell(stream: *c.FILE) c_long;
extern "c" fn chmod(path: [*:0]const u8, mode: c.mode_t) c_int;
extern "c" fn mkdir(path: [*:0]const u8, mode: c.mode_t) c_int;
extern "c" fn rename(old: [*:0]const u8, new: [*:0]const u8) c_int;
extern "c" fn unlink(path: [*:0]const u8) c_int;
const has_darwin_arc4random = builtin.os.tag.isDarwin();
const getrandom = if (has_darwin_arc4random) void else struct {
    extern "c" fn getrandom(buf: [*]u8, buflen: usize, flags: c_uint) isize;
}.getrandom;
const arc4random_buf = if (has_darwin_arc4random) struct {
    extern "c" fn arc4random_buf(buf: [*]u8, nbytes: usize) void;
}.arc4random_buf else void;

pub const RTLD_NOW_GLOBAL: c.RTLD = .{ .NOW = true, .GLOBAL = true };

pub const Mutex = struct {
    raw: c.pthread_mutex_t = c.PTHREAD_MUTEX_INITIALIZER,

    pub fn init() Mutex {
        return .{};
    }

    pub fn lock(self: *Mutex) void {
        _ = c.pthread_mutex_lock(&self.raw);
    }

    pub fn unlock(self: *Mutex) void {
        _ = c.pthread_mutex_unlock(&self.raw);
    }

    pub fn deinit(self: *Mutex) void {
        _ = c.pthread_mutex_destroy(&self.raw);
    }
};

pub fn ignoreSigpipe() void {
    const sig_ign: SigHandler = @ptrFromInt(1);
    _ = signal(@intCast(@backingInt(c.SIG.PIPE)), sig_ign);
}

pub fn installSignalHandler(sig: c.SIG, handler: *const fn (c_int) callconv(.c) void) void {
    _ = signal(@intCast(@backingInt(sig)), handler);
}

pub fn unixTimestamp() i64 {
    return time(null);
}

pub fn sleepMs(ms: u32) void {
    var ts: c.timespec = .{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    while (c.nanosleep(&ts, &ts) == -1 and errnoVal() == @backingInt(c.E.INTR)) {}
}

pub fn errnoVal() c_int {
    return c._errno().*;
}

pub fn closeFd(fd: c_int) void {
    if (fd >= 0) {
        _ = c.close(fd);
    }
}

pub fn shutdownFd(fd: c_int) void {
    if (fd >= 0) {
        _ = c.shutdown(fd, c.SHUT.RDWR);
    }
}

pub fn setNonBlocking(fd: c_int, enabled: bool) void {
    const flags = c.fcntl(fd, c.F.GETFL, @as(c_int, 0));
    if (flags < 0) return;
    const nonblock_bit: c_int = @bitCast(c.O{ .NONBLOCK = true });
    const next = if (enabled) (flags | nonblock_bit) else (flags & ~nonblock_bit);
    _ = c.fcntl(fd, c.F.SETFL, next);
}

pub fn setCloexec(fd: c_int) void {
    const flags = c.fcntl(fd, c.F.GETFD, @as(c_int, 0));
    if (flags >= 0) {
        _ = c.fcntl(fd, c.F.SETFD, flags | c.FD_CLOEXEC);
    }
}

pub fn setSocketTimeouts(fd: c_int, timeout_ms: i32) void {
    var tv: c.timeval = .{
        .sec = @intCast(@divTrunc(timeout_ms, 1000)),
        .usec = @intCast(@mod(timeout_ms, 1000) * 1000),
    };
    _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.RCVTIMEO, &tv, @sizeOf(c.timeval));
    _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.SNDTIMEO, &tv, @sizeOf(c.timeval));
}

pub fn setTcpKeepalive(fd: c_int, idle_sec: c_int, interval_sec: c_int, count: c_int) void {
    if (fd < 0) return;
    var yes: c_int = 1;
    if (@hasDecl(c.SO, "KEEPALIVE")) {
        _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.KEEPALIVE, &yes, @sizeOf(c_int));
    }
    if (@hasDecl(c, "IPPROTO") and @hasDecl(c.IPPROTO, "TCP") and @hasDecl(c, "TCP")) {
        const tcp_proto: c_int = @intCast(c.IPPROTO.TCP);
        if (idle_sec > 0) {
            var v = idle_sec;
            if (@hasDecl(c.TCP, "KEEPIDLE")) {
                _ = c.setsockopt(fd, tcp_proto, c.TCP.KEEPIDLE, &v, @sizeOf(c_int));
            } else if (@hasDecl(c.TCP, "KEEPALIVE")) {
                _ = c.setsockopt(fd, tcp_proto, c.TCP.KEEPALIVE, &v, @sizeOf(c_int));
            }
        }
        if (interval_sec > 0 and @hasDecl(c.TCP, "KEEPINTVL")) {
            var v = interval_sec;
            _ = c.setsockopt(fd, tcp_proto, c.TCP.KEEPINTVL, &v, @sizeOf(c_int));
        }
        if (count > 0 and @hasDecl(c.TCP, "KEEPCNT")) {
            var v = count;
            _ = c.setsockopt(fd, tcp_proto, c.TCP.KEEPCNT, &v, @sizeOf(c_int));
        }
    }
}

pub const NetError = error{
    ResolveFailed,
    SocketFailed,
    BindFailed,
    ListenFailed,
    ConnectFailed,
    ReadFailed,
    WriteFailed,
    UnexpectedEof,
    Timeout,
};

pub fn listenTcp(host: []const u8, port: u16) NetError!c_int {
    var host_buf: [256]u8 = undefined;
    if (host.len >= host_buf.len) return error.ResolveFailed;
    @memcpy(host_buf[0..host.len], host);
    host_buf[host.len] = 0;
    const host_z: [*:0]const u8 = host_buf[0..host.len :0];

    var port_buf: [16]u8 = undefined;
    const port_str = std.fmt.bufPrint(&port_buf, "{d}\x00", .{port}) catch return error.ResolveFailed;
    const port_z: [*:0]const u8 = port_str[0 .. port_str.len - 1 :0];

    var hints: c.addrinfo = std.mem.zeroes(c.addrinfo);
    hints.family = c.AF.UNSPEC;
    hints.socktype = c.SOCK.STREAM;
    hints.flags = .{ .PASSIVE = true };

    var res: ?*c.addrinfo = null;
    if (@backingInt(c.getaddrinfo(host_z, port_z, &hints, &res)) != 0 or res == null) {
        return error.ResolveFailed;
    }
    defer c.freeaddrinfo(res.?);

    var cur = res;
    while (cur) |ai| : (cur = ai.next) {
        const fd = c.socket(@intCast(ai.family), @intCast(ai.socktype), @intCast(ai.protocol));
        if (fd < 0) continue;
        setCloexec(fd);

        var yes: c_int = 1;
        _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.REUSEADDR, &yes, @sizeOf(c_int));

        if (c.bind(fd, ai.addr, ai.addrlen) == 0) {
            if (c.listen(fd, 128) == 0) {
                setNonBlocking(fd, true);
                return fd;
            }
            closeFd(fd);
            return error.ListenFailed;
        }
        closeFd(fd);
    }
    return error.BindFailed;
}

pub fn connectTcp(host: []const u8, port: u16, timeout_ms: i32) NetError!c_int {
    var host_buf: [512]u8 = undefined;
    if (host.len == 0 or host.len >= host_buf.len) return error.ResolveFailed;
    @memcpy(host_buf[0..host.len], host);
    host_buf[host.len] = 0;
    const host_z: [*:0]const u8 = host_buf[0..host.len :0];

    var port_buf: [16]u8 = undefined;
    const port_str = std.fmt.bufPrint(&port_buf, "{d}\x00", .{port}) catch return error.ResolveFailed;
    const port_z: [*:0]const u8 = port_str[0 .. port_str.len - 1 :0];

    var hints: c.addrinfo = std.mem.zeroes(c.addrinfo);
    hints.family = c.AF.UNSPEC;
    hints.socktype = c.SOCK.STREAM;

    var res: ?*c.addrinfo = null;
    if (@backingInt(c.getaddrinfo(host_z, port_z, &hints, &res)) != 0 or res == null) {
        return error.ResolveFailed;
    }
    defer c.freeaddrinfo(res.?);

    var cur = res;
    while (cur) |ai| : (cur = ai.next) {
        const addr_ptr = ai.addr orelse continue;
        const fd = c.socket(@intCast(ai.family), @intCast(ai.socktype), @intCast(ai.protocol));
        if (fd < 0) continue;
        setCloexec(fd);
        setNonBlocking(fd, true);

        const rc = c.connect(fd, addr_ptr, ai.addrlen);
        if (rc == 0) {
            setNonBlocking(fd, false);
            return fd;
        }
        if (errnoVal() == @backingInt(c.E.INPROGRESS)) {
            var pfd = [_]c.pollfd{.{
                .fd = fd,
                .events = c.POLL.OUT,
                .revents = 0,
            }};
            const prc = c.poll(&pfd, 1, timeout_ms);
            if (prc > 0) {
                var so_err: c_int = 0;
                var len: c.socklen_t = @sizeOf(c_int);
                if (c.getsockopt(fd, c.SOL.SOCKET, c.SO.ERROR, &so_err, &len) == 0 and so_err == 0) {
                    setNonBlocking(fd, false);
                    return fd;
                }
            }
        }
        closeFd(fd);
    }
    return error.ConnectFailed;
}

pub fn connectIpv4Bytes(ip4: [4]u8, port: u16, timeout_ms: i32) NetError!c_int {
    var addr: c.sockaddr.in = .{
        .family = c.AF.INET,
        .port = std.mem.nativeToBig(u16, port),
        .addr = @bitCast(ip4),
    };
    return connectSockaddr(@ptrCast(&addr), @sizeOf(c.sockaddr.in), c.AF.INET, timeout_ms);
}

pub fn connectIpv6Bytes(ip6: [16]u8, port: u16, timeout_ms: i32) NetError!c_int {
    var addr: c.sockaddr.in6 = .{
        .family = c.AF.INET6,
        .port = std.mem.nativeToBig(u16, port),
        .flowinfo = 0,
        .addr = ip6,
        .scope_id = 0,
    };
    return connectSockaddr(@ptrCast(&addr), @sizeOf(c.sockaddr.in6), c.AF.INET6, timeout_ms);
}

fn connectSockaddr(sa: *const c.sockaddr, salen: c.socklen_t, family: u32, timeout_ms: i32) NetError!c_int {
    const fd = c.socket(family, c.SOCK.STREAM, 0);
    if (fd < 0) return error.SocketFailed;
    setCloexec(fd);
    setNonBlocking(fd, true);

    const rc = c.connect(fd, sa, salen);
    if (rc == 0) {
        setNonBlocking(fd, false);
        return fd;
    }
    if (errnoVal() == @backingInt(c.E.INPROGRESS)) {
        var pfd = [_]c.pollfd{.{
            .fd = fd,
            .events = c.POLL.OUT,
            .revents = 0,
        }};
        const prc = c.poll(&pfd, 1, timeout_ms);
        if (prc > 0) {
            var so_err: c_int = 0;
            var len: c.socklen_t = @sizeOf(c_int);
            if (c.getsockopt(fd, c.SOL.SOCKET, c.SO.ERROR, &so_err, &len) == 0 and so_err == 0) {
                setNonBlocking(fd, false);
                return fd;
            }
        }
    }
    closeFd(fd);
    return error.ConnectFailed;
}

pub const AcceptResult = union(enum) {
    client: c_int,
    timeout,
    closed,
};

pub fn acceptClientWithTimeout(listen_fd: c_int, timeout_ms: i32) AcceptResult {
    if (listen_fd < 0) return .closed;
    while (true) {
        var pfd = [_]c.pollfd{.{
            .fd = listen_fd,
            .events = c.POLL.IN,
            .revents = 0,
        }};
        const prc = c.poll(&pfd, 1, timeout_ms);
        if (prc < 0) {
            if (errnoVal() == @backingInt(c.E.INTR)) continue;
            return .closed;
        }
        if (prc == 0) return .timeout;
        if ((pfd[0].revents & (c.POLL.ERR | c.POLL.HUP | c.POLL.NVAL)) != 0) {
            return .closed;
        }
        const client_fd = c.accept(listen_fd, null, null);
        if (client_fd >= 0) {
            setCloexec(client_fd);
            setNonBlocking(client_fd, false);
            return .{ .client = client_fd };
        }
        const err = errnoVal();
        if (err == @backingInt(c.E.INTR)) continue;
        if (err == @backingInt(c.E.AGAIN)) return .timeout;
        return .closed;
    }
}

pub fn acceptClient(listen_fd: c_int) ?c_int {
    while (true) {
        const client_fd = c.accept(listen_fd, null, null);
        if (client_fd >= 0) {
            setCloexec(client_fd);
            setNonBlocking(client_fd, false);
            return client_fd;
        }
        const err = errnoVal();
        if (err == @backingInt(c.E.INTR)) continue;
        return null;
    }
}

pub fn writeAll(fd: c_int, data: []const u8) NetError!void {
    var sent: usize = 0;
    while (sent < data.len) {
        const n = c.send(fd, data.ptr + sent, data.len - sent, c.MSG.NOSIGNAL);
        if (n < 0) {
            const err = errnoVal();
            if (err == @backingInt(c.E.INTR)) continue;
            return error.WriteFailed;
        }
        if (n == 0) return error.WriteFailed;
        sent += @intCast(n);
    }
}

pub fn readSome(fd: c_int, buf: []u8) NetError!usize {
    while (true) {
        const n = c.recv(fd, buf.ptr, buf.len, 0);
        if (n < 0) {
            const err = errnoVal();
            if (err == @backingInt(c.E.INTR)) continue;
            if (err == @backingInt(c.E.AGAIN)) return error.Timeout;
            return error.ReadFailed;
        }
        return @intCast(n);
    }
}

pub fn readExact(fd: c_int, buf: []u8) NetError!void {
    var offset: usize = 0;
    while (offset < buf.len) {
        const n = try readSome(fd, buf[offset..]);
        if (n == 0) return error.UnexpectedEof;
        offset += n;
    }
}

pub fn writeOut(bytes: []const u8) void {
    writeFdAll(1, bytes);
}

pub fn writeErr(bytes: []const u8) void {
    writeFdAll(2, bytes);
}

fn writeFdAll(fd: c_int, bytes: []const u8) void {
    var sent: usize = 0;
    while (sent < bytes.len) {
        const n = c.write(fd, bytes.ptr + sent, bytes.len - sent);
        if (n <= 0) break;
        sent += @intCast(n);
    }
}

pub fn printOut(allocator: std.mem.Allocator, comptime fmt: []const u8, args: anytype) void {
    const s = std.fmt.allocPrint(allocator, fmt, args) catch return;
    defer allocator.free(s);
    writeOut(s);
}

pub fn printErr(allocator: std.mem.Allocator, comptime fmt: []const u8, args: anytype) void {
    const s = std.fmt.allocPrint(allocator, fmt, args) catch return;
    defer allocator.free(s);
    writeErr(s);
}

/// Fills `buf` with cryptographically strong uniform random bytes (for TLS key exchange).
pub fn fillRandom(buf: []u8) error{RandomFailed}!void {
    var i: usize = 0;
    while (i < buf.len) {
        const dst = buf[i..];
        const n: usize = if (comptime has_darwin_arc4random) blk: {
            arc4random_buf(dst.ptr, dst.len);
            break :blk dst.len;
        } else blk: {
            const rc = getrandom(dst.ptr, dst.len, 0);
            if (rc < 0) {
                if (errnoVal() == @backingInt(c.E.INTR)) continue;
                return error.RandomFailed;
            }
            if (rc == 0) return error.RandomFailed;
            break :blk @intCast(rc);
        };
        i += n;
    }
}

/// Fills `buf` with cryptographically strong non-zero random bytes (for PKCS#1 v1.5 padding).
pub fn fillRandomNonZero(buf: []u8) error{RandomFailed}!void {
    var tmp: [256]u8 = undefined;
    var i: usize = 0;
    while (i < buf.len) {
        const want = @min(tmp.len, buf.len - i);
        const n: usize = if (comptime has_darwin_arc4random) blk: {
            arc4random_buf(&tmp, want);
            break :blk want;
        } else blk: {
            const rc = getrandom(&tmp, want, 0);
            if (rc < 0) {
                if (errnoVal() == @backingInt(c.E.INTR)) continue;
                return error.RandomFailed;
            }
            if (rc == 0) return error.RandomFailed;
            break :blk @intCast(rc);
        };
        for (tmp[0..n]) |b| {
            if (b != 0) {
                buf[i] = b;
                i += 1;
                if (i == buf.len) break;
            }
        }
    }
}

pub fn readFileAlloc(allocator: std.mem.Allocator, path: []const u8, max_bytes: usize) ![]u8 {
    const path_z = try allocator.dupeSentinel(u8, path, 0);
    defer allocator.free(path_z);

    const fp = c.fopen(path_z.ptr, "rb") orelse return error.FileNotFound;
    defer _ = c.fclose(fp);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var buf: [4096]u8 = undefined;
    while (true) {
        const n = c.fread(&buf, 1, buf.len, fp);
        if (n > 0) {
            if (out.items.len + n > max_bytes) return error.FileTooBig;
            try out.appendSlice(allocator, buf[0..n]);
        }
        if (n < buf.len) {
            if (ferror(fp) != 0) return error.ReadFailed;
            break;
        }
    }
    return try out.toOwnedSlice(allocator);
}

pub fn readFileTailAlloc(allocator: std.mem.Allocator, path: []const u8, max_tail_bytes: usize) ![]u8 {
    const path_z = try allocator.dupeSentinel(u8, path, 0);
    defer allocator.free(path_z);

    const fp = c.fopen(path_z.ptr, "rb") orelse return error.FileNotFound;
    defer _ = c.fclose(fp);

    if (fseek(fp, 0, c.SEEK.END) == 0) {
        const total_len = ftell(fp);
        if (total_len >= 0) {
            const ulen: usize = @intCast(total_len);
            const offset: c_long = if (ulen > max_tail_bytes)
                @intCast(ulen - max_tail_bytes)
            else
                0;
            if (fseek(fp, offset, c.SEEK.SET) != 0) return error.ReadFailed;
        } else {
            if (fseek(fp, 0, c.SEEK.SET) != 0) return error.ReadFailed;
        }
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var buf: [4096]u8 = undefined;
    while (true) {
        const n = c.fread(&buf, 1, buf.len, fp);
        if (n > 0) {
            const remaining = max_tail_bytes -| out.items.len;
            const take = @min(n, remaining);
            try out.appendSlice(allocator, buf[0..take]);
            if (out.items.len >= max_tail_bytes) break;
        }
        if (n < buf.len) {
            if (ferror(fp) != 0) return error.ReadFailed;
            break;
        }
    }
    return try out.toOwnedSlice(allocator);
}

pub fn writeFileAll(allocator: std.mem.Allocator, path: []const u8, data: []const u8) !void {
    const path_z = try allocator.dupeSentinel(u8, path, 0);
    defer allocator.free(path_z);

    const fp = c.fopen(path_z.ptr, "wb") orelse return error.OpenFailed;
    defer _ = c.fclose(fp);

    var written: usize = 0;
    while (written < data.len) {
        const n = c.fwrite(data.ptr + written, 1, data.len - written, fp);
        if (n == 0) return error.WriteFailed;
        written += n;
    }
}

/// Atomically writes `data` to `path` with `0o600` permissions using a sibling `.tmp` file.
pub fn writeFilePrivate(allocator: std.mem.Allocator, path: []const u8, data: []const u8) !void {
    const path_z = try allocator.dupeSentinel(u8, path, 0);
    defer allocator.free(path_z);

    const tmp_path = try std.fmt.allocPrint(allocator, "{s}.tmp", .{path});
    defer allocator.free(tmp_path);
    const tmp_z = try allocator.dupeSentinel(u8, tmp_path, 0);
    defer allocator.free(tmp_z);

    errdefer _ = unlink(tmp_z.ptr);

    {
        const fp = c.fopen(tmp_z.ptr, "wb") orelse return error.OpenFailed;
        errdefer _ = c.fclose(fp);

        var written: usize = 0;
        while (written < data.len) {
            const n = c.fwrite(data.ptr + written, 1, data.len - written, fp);
            if (n == 0) return error.WriteFailed;
            written += n;
        }
        if (c.fclose(fp) != 0) return error.WriteFailed;
    }

    if (chmod(tmp_z.ptr, 0o600) != 0) return error.ChmodFailed;
    if (rename(tmp_z.ptr, path_z.ptr) != 0) return error.RenameFailed;
}

/// Creates a directory and any missing parents with private permissions.
/// Existing path components are accepted.
pub fn ensureDirPath(allocator: std.mem.Allocator, path: []const u8) !void {
    const trimmed = std.mem.trim(u8, path, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidPath;

    const path_z = try allocator.dupeSentinel(u8, trimmed, 0);
    defer allocator.free(path_z);

    var idx: usize = if (trimmed[0] == '/') 1 else 0;
    while (idx <= trimmed.len) {
        if (idx == trimmed.len or trimmed[idx] == '/') {
            const saved = path_z[idx];
            path_z[idx] = 0;
            if (mkdir(path_z.ptr, @as(c.mode_t, 0o700)) != 0 and errnoVal() != @as(c_int, @intCast(@backingInt(c.E.EXIST)))) {
                return error.CreateDirFailed;
            }
            path_z[idx] = saved;
            if (idx == trimmed.len) break;
            while (idx < trimmed.len and trimmed[idx] == '/') : (idx += 1) {}
        } else {
            idx += 1;
        }
    }
}
