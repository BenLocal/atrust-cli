const std = @import("std");
const c_api = @import("../common/c_api.zig");
const types = @import("../common/types.zig");

pub const DEFAULT_OPENVPN_BIN = "openvpn";

pub const Options = struct {
    config_path: []const u8 = "",
    binary: []const u8 = DEFAULT_OPENVPN_BIN,
    management_socket: ?[]const u8 = null,
};

fn unlinkPath(allocator: std.mem.Allocator, path: []const u8) void {
    const path_z = allocator.dupeSentinel(u8, path, 0) catch return;
    defer allocator.free(path_z);
    _ = c_api.c.unlink(path_z.ptr);
}

fn chmodPath(allocator: std.mem.Allocator, path: []const u8, mode: c_api.c.mode_t) void {
    const path_z = allocator.dupeSentinel(u8, path, 0) catch return;
    defer allocator.free(path_z);
    _ = c_api.c.chmod(path_z.ptr, mode);
}

fn pathExists(allocator: std.mem.Allocator, path: []const u8) bool {
    const path_z = allocator.dupeSentinel(u8, path, 0) catch return false;
    defer allocator.free(path_z);
    return c_api.c.access(path_z.ptr, 0) == 0;
}

fn executableExists(allocator: std.mem.Allocator, path: []const u8) bool {
    const path_z = allocator.dupeSentinel(u8, path, 0) catch return false;
    defer allocator.free(path_z);
    return c_api.c.access(path_z.ptr, 1) == 0;
}

pub fn binaryExists(allocator: std.mem.Allocator, binary: []const u8, path_env: []const u8) bool {
    if (binary.len == 0) return false;
    if (std.mem.indexOfScalar(u8, binary, '/') != null) return executableExists(allocator, binary);

    var paths = std.mem.splitScalar(u8, path_env, ':');
    while (paths.next()) |dir| {
        if (dir.len == 0) continue;
        const candidate = std.fmt.allocPrint(allocator, "{s}/{s}", .{ dir, binary }) catch return false;
        defer allocator.free(candidate);
        if (executableExists(allocator, candidate)) return true;
    }
    return false;
}

fn randomToken(allocator: std.mem.Allocator) ![]u8 {
    var raw: [16]u8 = undefined;
    try c_api.fillRandom(&raw);
    const hex_chars = "0123456789abcdef";
    var hex: [32]u8 = undefined;
    for (raw, 0..) |byte, i| {
        hex[i * 2] = hex_chars[byte >> 4];
        hex[i * 2 + 1] = hex_chars[byte & 0x0f];
    }
    return allocator.dupe(u8, &hex);
}

fn writeFileFd(fd: c_int, data: []const u8) !void {
    var offset: usize = 0;
    while (offset < data.len) {
        const n = c_api.c.write(fd, data.ptr + offset, data.len - offset);
        if (n < 0) {
            if (c_api.errnoVal() == @as(c_int, @intCast(@backingInt(c_api.c.E.INTR)))) continue;
            return error.WriteFailed;
        }
        if (n == 0) return error.WriteFailed;
        offset += @intCast(n);
    }
}

const Management = struct {
    fd: c_int,

    fn connect(path: []const u8, timeout_ms: i32) !Management {
        if (path.len == 0 or path.len >= 100) return error.InvalidManagementSocket;
        const fd = c_api.c.socket(c_api.c.AF.UNIX, c_api.c.SOCK.STREAM, 0);
        if (fd < 0) return error.SocketFailed;
        errdefer c_api.closeFd(fd);
        c_api.setCloexec(fd);
        c_api.setNonBlocking(fd, true);

        var addr: c_api.c.sockaddr.un = std.mem.zeroes(c_api.c.sockaddr.un);
        addr.family = c_api.c.AF.UNIX;
        @memcpy(addr.path[0..path.len], path);
        addr.path[path.len] = 0;
        const rc = c_api.c.connect(fd, @ptrCast(&addr), @sizeOf(c_api.c.sockaddr.un));
        if (rc != 0) {
            if (c_api.errnoVal() != @as(c_int, @intCast(@backingInt(c_api.c.E.INPROGRESS)))) {
                return error.ConnectFailed;
            }
            var pfd = [_]c_api.c.pollfd{.{ .fd = fd, .events = c_api.c.POLL.OUT, .revents = 0 }};
            if (c_api.c.poll(&pfd, 1, timeout_ms) <= 0) return error.Timeout;
            var so_err: c_int = 0;
            var len: c_api.c.socklen_t = @sizeOf(c_int);
            if (c_api.c.getsockopt(fd, c_api.c.SOL.SOCKET, c_api.c.SO.ERROR, &so_err, &len) != 0 or so_err != 0) {
                return error.ConnectFailed;
            }
        }
        c_api.setNonBlocking(fd, false);
        c_api.setSocketTimeouts(fd, timeout_ms);
        return .{ .fd = fd };
    }

    fn deinit(self: *Management) void {
        c_api.closeFd(self.fd);
        self.fd = -1;
    }

    fn write(self: *Management, data: []const u8) !void {
        try c_api.writeAll(self.fd, data);
    }

    fn read(self: *Management, buf: []u8) !usize {
        return try c_api.readSome(self.fd, buf);
    }
};

pub const OpenVpn = struct {
    allocator: std.mem.Allocator,
    io_threaded: std.Io.Threaded,
    options: Options,
    runtime_token: []u8,
    child: ?std.process.Child = null,
    management_path: []u8,
    credentials_path: ?[]u8 = null,
    connected: bool = false,
    tunnel_status: i32 = 0,
    last_state: []u8,

    pub fn init(allocator: std.mem.Allocator, options: Options) !OpenVpn {
        if (options.config_path.len == 0) return error.OpenVpnConfigRequired;
        if (!pathExists(allocator, options.config_path)) return error.OpenVpnConfigNotFound;
        var io_threaded = std.Io.Threaded.init(allocator, .{ .async_limit = .nothing, .concurrent_limit = .nothing });
        errdefer io_threaded.deinit();
        const runtime_token = try randomToken(allocator);
        errdefer allocator.free(runtime_token);
        const management_path = if (options.management_socket) |path|
            try allocator.dupe(u8, path)
        else
            try std.fmt.allocPrint(allocator, "/tmp/atrust-cli-openvpn-{s}.sock", .{runtime_token});
        errdefer allocator.free(management_path);
        return .{
            .allocator = allocator,
            .io_threaded = io_threaded,
            .options = options,
            .runtime_token = runtime_token,
            .management_path = management_path,
            .last_state = try allocator.dupe(u8, "DISCONNECTED"),
        };
    }

    pub fn deinit(self: *OpenVpn) void {
        self.stop();
        if (self.credentials_path) |path| {
            unlinkPath(self.allocator, path);
            self.allocator.free(path);
            self.credentials_path = null;
        }
        unlinkPath(self.allocator, self.management_path);
        self.allocator.free(self.management_path);
        self.allocator.free(self.last_state);
        self.allocator.free(self.runtime_token);
        self.io_threaded.deinit();
    }

    pub fn version(self: *const OpenVpn, allocator: std.mem.Allocator) ![]u8 {
        _ = self;
        return allocator.dupe(u8, "openvpn-managed");
    }

    pub fn queryStatus(self: *OpenVpn, allocator: std.mem.Allocator, _: []const u8) !types.StatusSnapshot {
        _ = allocator;
        _ = self.reapExited();
        if (self.child == null) {
            self.connected = false;
            self.tunnel_status = 0;
            return .{};
        }
        self.refreshState();
        return .{
            .sdk_code = 0,
            .user_status = if (self.connected) 2 else 0,
            .tunnel_status = self.tunnel_status,
            .connected = self.connected,
        };
    }

    pub fn keepalive(self: *OpenVpn, _: std.mem.Allocator) !bool {
        _ = self.reapExited();
        if (self.child == null) return false;
        self.refreshState();
        return self.connected;
    }

    pub fn loginByPwd(
        self: *OpenVpn,
        allocator: std.mem.Allocator,
        _: []const u8,
        username: []const u8,
        password: []const u8,
        _: bool,
    ) !types.LoginResult {
        if (username.len == 0 or password.len == 0) {
            return .{ .rc = -2, .next_auth = .password, .error_message = try allocator.dupe(u8, "OpenVPN username and password are required") };
        }
        try self.writeCredentials(username, password);
        if (self.child == null) try self.startProcess();

        var mgmt = self.waitManagement(15_000) catch blk: {
            if (self.child != null) {
                self.stop();
                try self.startProcess();
            }
            break :blk try self.waitManagement(15_000);
        };
        defer mgmt.deinit();
        try mgmt.write("state on\n");
        try mgmt.write("hold release\n");

        const deadline = c_api.unixTimestamp() + 45;
        var buf: [4096]u8 = undefined;
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        while (c_api.unixTimestamp() < deadline) {
            const n = mgmt.read(&buf) catch |err| {
                if (err == error.Timeout) continue;
                return err;
            };
            if (n == 0) break;
            try data.appendSlice(allocator, buf[0..n]);
            if (std.mem.indexOf(u8, data.items, ">STATE:") != null) {
                self.parseManagementState(data.items);
                if (self.connected) {
                    return .{ .rc = 0, .next_auth = .ok };
                }
                if (std.mem.indexOf(u8, data.items, ",AUTH,") != null or std.mem.indexOf(u8, data.items, ",EXITING,") != null) {
                    break;
                }
            }
        }
        self.refreshState();
        if (self.connected) return .{ .rc = 0, .next_auth = .ok };
        return .{ .rc = 1, .next_auth = .unsupported, .error_message = try allocator.dupe(u8, "OpenVPN did not reach CONNECTED state") };
    }

    pub fn logout(self: *OpenVpn, _: std.mem.Allocator) i32 {
        self.stop();
        return 0;
    }

    pub fn fetchSms(self: *OpenVpn, allocator: std.mem.Allocator) !types.SmsFetchResult {
        _ = self;
        return .{ .rc = 1, .error_message = try allocator.dupe(u8, "SMS verification is not supported by the OpenVPN backend") };
    }

    pub fn loginBySms(self: *OpenVpn, allocator: std.mem.Allocator, _: []const u8) !types.LoginResult {
        _ = self;
        return .{ .rc = 1, .next_auth = .unsupported, .error_message = try allocator.dupe(u8, "SMS verification is not supported by the OpenVPN backend") };
    }

    pub fn loginByTotp(self: *OpenVpn, allocator: std.mem.Allocator, _: []const u8) !types.LoginResult {
        _ = self;
        return .{ .rc = 1, .next_auth = .unsupported, .error_message = try allocator.dupe(u8, "TOTP verification is not supported by the OpenVPN backend") };
    }

    pub fn loginByRadius(self: *OpenVpn, allocator: std.mem.Allocator, _: []const u8) !types.LoginResult {
        _ = self;
        return .{ .rc = 1, .next_auth = .unsupported, .error_message = try allocator.dupe(u8, "RADIUS verification is not supported by the OpenVPN backend") };
    }

    pub fn fetchCaptcha(self: *OpenVpn, allocator: std.mem.Allocator, _: []const u8) !types.CaptchaFetchResult {
        _ = self;
        return .{
            .rc = 1,
            .mime = try allocator.dupe(u8, "text/plain"),
            .image_data = try allocator.dupe(u8, ""),
            .error_message = try allocator.dupe(u8, "Graphic captcha is not supported by the OpenVPN backend"),
        };
    }

    pub fn checkCaptcha(self: *OpenVpn, allocator: std.mem.Allocator, _: []const u8) !types.LoginResult {
        _ = self;
        return .{ .rc = 1, .next_auth = .unsupported, .error_message = try allocator.dupe(u8, "Graphic captcha is not supported by the OpenVPN backend") };
    }

    fn writeCredentials(self: *OpenVpn, username: []const u8, password: []const u8) !void {
        if (std.mem.indexOfAny(u8, username, "\r\n") != null or std.mem.indexOfAny(u8, password, "\r\n") != null) {
            return error.InvalidCredentials;
        }
        if (self.credentials_path == null) {
            self.credentials_path = try std.fmt.allocPrint(self.allocator, "/tmp/atrust-cli-openvpn-{s}.auth", .{self.runtime_token});
            errdefer {
                self.allocator.free(self.credentials_path.?);
                self.credentials_path = null;
            }
        }
        const path = self.credentials_path.?;
        const path_z = self.allocator.dupeSentinel(u8, path, 0) catch return error.CredentialsFileOpenFailed;
        defer self.allocator.free(path_z);
        const fd = c_api.c.open(path_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, @as(c_api.c.mode_t, 0o600));
        if (fd < 0) return error.CredentialsFileOpenFailed;
        defer c_api.closeFd(fd);
        try writeFileFd(fd, username);
        try writeFileFd(fd, "\n");
        try writeFileFd(fd, password);
        try writeFileFd(fd, "\n");
    }

    fn startProcess(self: *OpenVpn) !void {
        unlinkPath(self.allocator, self.management_path);
        const argv = [_][]const u8{
            self.options.binary,
            "--config",
            self.options.config_path,
            "--auth-user-pass",
            self.credentials_path orelse return error.CredentialsFileOpenFailed,
            "--management",
            self.management_path,
            "unix",
            "--management-hold",
            "--management-log-cache",
            "100",
        };
        const child = try std.process.spawn(self.io_threaded.io(), .{
            .argv = &argv,
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .ignore,
        });
        self.child = child;
        self.connected = false;
        self.tunnel_status = 1;
    }

    fn waitManagement(self: *OpenVpn, timeout_ms: i64) !Management {
        const deadline = c_api.unixTimestamp() + @divTrunc(timeout_ms + 999, 1000);
        while (c_api.unixTimestamp() < deadline) {
            if (Management.connect(self.management_path, 1_000)) |mgmt| {
                chmodPath(self.allocator, self.management_path, @as(c_api.c.mode_t, 0o600));
                return mgmt;
            } else |_| {}
            c_api.sleepMs(100);
        }
        return error.ManagementUnavailable;
    }

    fn refreshState(self: *OpenVpn) void {
        var mgmt = Management.connect(self.management_path, 500) catch {
            self.connected = false;
            self.tunnel_status = 0;
            return;
        };
        defer mgmt.deinit();
        mgmt.write("state\n") catch {
            self.connected = false;
            self.tunnel_status = 0;
            return;
        };
        var buf: [4096]u8 = undefined;
        const n = mgmt.read(&buf) catch {
            self.connected = false;
            self.tunnel_status = 0;
            return;
        };
        if (n > 0) self.parseManagementState(buf[0..n]);
    }

    fn parseManagementState(self: *OpenVpn, raw: []const u8) void {
        var it = std.mem.splitSequence(u8, raw, ">STATE:");
        _ = it.next();
        while (it.next()) |line| {
            const end = std.mem.indexOfScalar(u8, line, '\n') orelse line.len;
            var fields = std.mem.splitScalar(u8, line[0..end], ',');
            _ = fields.next();
            const state = fields.next() orelse continue;
            const next_state = self.allocator.dupe(u8, state) catch continue;
            self.allocator.free(self.last_state);
            self.last_state = next_state;
            if (std.mem.eql(u8, state, "CONNECTED")) {
                self.connected = true;
                self.tunnel_status = 2;
            } else {
                self.connected = false;
                self.tunnel_status = if (std.mem.eql(u8, state, "ASSIGN_IP") or std.mem.eql(u8, state, "ADD_ROUTES")) 1 else 0;
            }
        }
    }

    fn stop(self: *OpenVpn) void {
        _ = self.reapExited();
        if (self.child) |*child| {
            if (Management.connect(self.management_path, 500)) |mgmt_value| {
                var mgmt = mgmt_value;
                defer mgmt.deinit();
                mgmt.write("signal SIGTERM\n") catch {};
                c_api.sleepMs(2_000);
            } else |_| {}
            child.kill(self.io_threaded.io());
            self.child = null;
        }
        self.connected = false;
        self.tunnel_status = 0;
        unlinkPath(self.allocator, self.management_path);
    }

    fn reapExited(self: *OpenVpn) bool {
        const child = &(self.child orelse return false);
        const pid = child.id orelse {
            self.child = null;
            return true;
        };
        var status: c_int = 0;
        if (c_api.c.waitpid(pid, &status, c_api.c.W.NOHANG) == pid) {
            child.id = null;
            self.child = null;
            self.connected = false;
            self.tunnel_status = 0;
            return true;
        }
        return false;
    }
};

pub fn configExists(allocator: std.mem.Allocator, path: []const u8) bool {
    return pathExists(allocator, path);
}

test "parseManagementState tracks OpenVPN connection states" {
    var vpn = OpenVpn{
        .allocator = std.testing.allocator,
        .io_threaded = std.Io.Threaded.init(std.testing.allocator, .{ .async_limit = .nothing, .concurrent_limit = .nothing }),
        .options = .{ .config_path = "/tmp/client.ovpn" },
        .runtime_token = try std.testing.allocator.dupe(u8, "test-token"),
        .management_path = try std.testing.allocator.dupe(u8, "/tmp/test-openvpn.sock"),
        .last_state = try std.testing.allocator.dupe(u8, "DISCONNECTED"),
    };
    defer {
        std.testing.allocator.free(vpn.management_path);
        std.testing.allocator.free(vpn.last_state);
        std.testing.allocator.free(vpn.runtime_token);
        vpn.io_threaded.deinit();
    }
    vpn.parseManagementState(">STATE:1,ASSIGN_IP,10.0.0.2,server,\n");
    try std.testing.expectEqual(@as(i32, 1), vpn.tunnel_status);
    vpn.parseManagementState(">STATE:2,CONNECTED,SUCCESS,10.0.0.2,server,\n");
    try std.testing.expect(vpn.connected);
    try std.testing.expectEqual(@as(i32, 2), vpn.tunnel_status);
}
