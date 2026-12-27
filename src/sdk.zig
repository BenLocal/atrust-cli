const std = @import("std");
const c_api = @import("c_api.zig");
const c = c_api.c;

pub const DEFAULT_SDK_PATH = "/usr/share/sangfor/aTrust/resources/bin/libaTrustSDK.so";

pub const AuthType = enum(i32) {
    ok = 0,
    password = 1,
    sms = 2,
    common = 3,
    radius = 4,
    totp = 5,
    captcha = 100, // local / common_http_request pre-auth challenge
    unsupported = 0xff,

    pub fn fromRaw(raw: i32) AuthType {
        return switch (raw) {
            0 => .ok,
            1 => .password,
            2 => .sms,
            3 => .common,
            4 => .radius,
            5 => .totp,
            100 => .captcha,
            else => .unsupported,
        };
    }

    pub fn name(self: AuthType) []const u8 {
        return switch (self) {
            .ok => "ok",
            .password => "password",
            .sms => "sms",
            .common => "common",
            .radius => "radius",
            .totp => "totp",
            .captcha => "captcha",
            .unsupported => "unsupported",
        };
    }
};

pub const StatusSnapshot = struct {
    sdk_code: i32 = 0,
    user_status: i32 = 0,
    tunnel_status: i32 = 0,
    connected: bool = false,
};

pub const LoginResult = struct {
    rc: i32,
    next_auth: AuthType,
    error_message: ?[]u8 = null,
    phone_hint: ?[]u8 = null,
    ticket_or_data: ?[]u8 = null,

    pub fn deinit(self: *LoginResult, allocator: std.mem.Allocator) void {
        if (self.error_message) |s| allocator.free(s);
        if (self.phone_hint) |s| allocator.free(s);
        if (self.ticket_or_data) |s| allocator.free(s);
    }
};

pub const SmsFetchResult = struct {
    rc: i32,
    countdown: i32 = 60,
    phone_hint: ?[]u8 = null,
    error_message: ?[]u8 = null,

    pub fn deinit(self: *SmsFetchResult, allocator: std.mem.Allocator) void {
        if (self.phone_hint) |s| allocator.free(s);
        if (self.error_message) |s| allocator.free(s);
    }
};

pub const CaptchaFetchResult = struct {
    rc: i32,
    mime: []u8,
    image_data: []u8,
    captcha_id: ?[]u8 = null,
    error_message: ?[]u8 = null,

    pub fn deinit(self: *CaptchaFetchResult, allocator: std.mem.Allocator) void {
        allocator.free(self.mime);
        allocator.free(self.image_data);
        if (self.captcha_id) |s| allocator.free(s);
        if (self.error_message) |s| allocator.free(s);
    }
};

pub const HttpResp = struct {
    rc: i32,
    http_code: i32 = 0,
    headers: ?[]u8 = null,
    body: ?[]u8 = null,
    error_message: ?[]u8 = null,

    pub fn deinit(self: *HttpResp, allocator: std.mem.Allocator) void {
        if (self.headers) |s| allocator.free(s);
        if (self.body) |s| allocator.free(s);
        if (self.error_message) |s| allocator.free(s);
    }
};

// Verified C ABI layouts from /usr/share/sangfor/aTrust/resources/bin/libaTrustSDK.so (2.5.16.50)
const StatusOut = extern struct {
    user_status: i32,
    tunnel_status: i32,
};

const FetchSmsOut = extern struct {
    countdown: i32,
    phone: [516]u8,
};

const SmsAuthOut = extern struct {
    phone: [20]u8,
    _pad: [4]u8,
    msg: ?[*:0]const u8,
};

const CommonErrorOut = extern struct {
    err_code: i32,
    _pad: i32,
    msg: ?[*:0]const u8,
};

const CommonHttpOut = extern struct {
    http_code: i32,
    _pad: i32,
    headers: ?[*:0]const u8,
    body: ?[*:0]const u8,
};

const FnInitial = *const fn ([*:0]const u8) callconv(.c) c_int;
const FnUninitial = *const fn () callconv(.c) void;
const FnFree = *const fn (?*anyopaque) callconv(.c) void;
const FnErrorString = *const fn (c_int) callconv(.c) [*:0]const u8;
const FnGetCssdkVersion = *const fn ([*]u8) callconv(.c) void;
const FnQueryStatus = *const fn (*?*anyopaque) callconv(.c) c_int;
const FnLoginPwd = *const fn ([*:0]const u8, [*:0]const u8, u8, *c_int, *?*anyopaque) callconv(.c) c_int;
const FnFetchSms = *const fn (*?*anyopaque) callconv(.c) c_int;
const FnLoginSms = *const fn ([*:0]const u8, *c_int, *?*anyopaque) callconv(.c) c_int;
const FnLoginTotp = *const fn ([*:0]const u8, *c_int, *?*anyopaque) callconv(.c) c_int;
const FnLoginRadius = *const fn ([*:0]const u8, *c_int, *?*anyopaque) callconv(.c) c_int;
const FnLoginCommon = *const fn ([*:0]const u8, *c_int, *?*anyopaque) callconv(.c) c_int;
const FnLogout = *const fn () callconv(.c) c_int;
const FnCommonHttpRequest = *const fn ([*:0]const u8, [*:0]const u8, *?*anyopaque) callconv(.c) c_int;

const RealSdk = struct {
    handle: *anyopaque,
    atrust_initial: FnInitial,
    atrust_uninitial: FnUninitial,
    atrust_free: FnFree,
    atrust_error_string: FnErrorString,
    atrust_get_cssdk_version: FnGetCssdkVersion,
    atrust_sync_query_status: FnQueryStatus,
    atrust_sync_login_by_pwd: FnLoginPwd,
    atrust_sync_fetch_sms: FnFetchSms,
    atrust_sync_login_by_sms: FnLoginSms,
    atrust_sync_login_by_totp: FnLoginTotp,
    atrust_sync_login_by_radius: FnLoginRadius,
    atrust_sync_login: FnLoginCommon,
    atrust_sync_logout: FnLogout,
    atrust_common_http_request: FnCommonHttpRequest,
    initialized_server: ?[]u8 = null,

    fn loadSymbol(comptime T: type, handle: *anyopaque, sym_name: [*:0]const u8) !T {
        const ptr = c.dlsym(handle, sym_name) orelse return error.MissingSymbol;
        return @ptrCast(@alignCast(ptr));
    }

    fn open(path: []const u8, allocator: std.mem.Allocator) !RealSdk {
        const path_z = try allocator.dupeSentinel(u8, path, 0);
        defer allocator.free(path_z);

        const handle = c.dlopen(path_z.ptr, c_api.RTLD_NOW_GLOBAL) orelse {
            return error.DlopenFailed;
        };
        errdefer _ = c.dlclose(handle);

        return .{
            .handle = handle,
            .atrust_initial = try loadSymbol(FnInitial, handle, "atrust_initial"),
            .atrust_uninitial = try loadSymbol(FnUninitial, handle, "atrust_uninitial"),
            .atrust_free = try loadSymbol(FnFree, handle, "atrust_free"),
            .atrust_error_string = try loadSymbol(FnErrorString, handle, "atrust_error_string"),
            .atrust_get_cssdk_version = try loadSymbol(FnGetCssdkVersion, handle, "atrust_get_cssdk_version"),
            .atrust_sync_query_status = try loadSymbol(FnQueryStatus, handle, "atrust_sync_query_status"),
            .atrust_sync_login_by_pwd = try loadSymbol(FnLoginPwd, handle, "atrust_sync_login_by_pwd"),
            .atrust_sync_fetch_sms = try loadSymbol(FnFetchSms, handle, "atrust_sync_fetch_sms"),
            .atrust_sync_login_by_sms = try loadSymbol(FnLoginSms, handle, "atrust_sync_login_by_sms"),
            .atrust_sync_login_by_totp = try loadSymbol(FnLoginTotp, handle, "atrust_sync_login_by_totp"),
            .atrust_sync_login_by_radius = try loadSymbol(FnLoginRadius, handle, "atrust_sync_login_by_radius"),
            .atrust_sync_login = try loadSymbol(FnLoginCommon, handle, "atrust_sync_login"),
            .atrust_sync_logout = try loadSymbol(FnLogout, handle, "atrust_sync_logout"),
            .atrust_common_http_request = try loadSymbol(FnCommonHttpRequest, handle, "atrust_common_http_request"),
        };
    }

    fn close(self: *RealSdk, allocator: std.mem.Allocator) void {
        if (self.initialized_server) |s| {
            self.atrust_uninitial();
            allocator.free(s);
            self.initialized_server = null;
        }
        _ = c.dlclose(self.handle);
    }
};

const MockScenario = enum {
    direct,
    sms,
    captcha_then_sms,
    totp,
    radius,
    unsupported,
};

const MockSdk = struct {
    initialized_server: ?[]u8 = null,
    connected: bool = false,
    user_status: i32 = 0,
    tunnel_status: i32 = 0,
    scenario: MockScenario = .direct,
    captcha_solved: bool = false,
    expected_captcha: []const u8 = "4829",
    expected_sms: []const u8 = "123456",
    expected_totp: []const u8 = "654321",
    expected_radius: []const u8 = "rad-ok",
    sms_sent_count: u32 = 0,
    captcha_seq: u32 = 1,

    fn detectScenario(username: []const u8) MockScenario {
        if (std.mem.indexOf(u8, username, "captcha") != null) return .captcha_then_sms;
        if (std.mem.indexOf(u8, username, "sms") != null) return .sms;
        if (std.mem.indexOf(u8, username, "totp") != null) return .totp;
        if (std.mem.indexOf(u8, username, "radius") != null) return .radius;
        if (std.mem.indexOf(u8, username, "sso") != null or std.mem.indexOf(u8, username, "qr") != null) return .unsupported;
        return .direct;
    }

    fn deinit(self: *MockSdk, allocator: std.mem.Allocator) void {
        if (self.initialized_server) |s| {
            allocator.free(s);
            self.initialized_server = null;
        }
    }
};

pub const Sdk = union(enum) {
    real: RealSdk,
    mock: MockSdk,

    pub fn initReal(path: []const u8, allocator: std.mem.Allocator) !Sdk {
        return .{ .real = try RealSdk.open(path, allocator) };
    }

    pub fn initMock() Sdk {
        return .{ .mock = .{} };
    }

    pub fn deinit(self: *Sdk, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .real => |*r| r.close(allocator),
            .mock => |*m| m.deinit(allocator),
        }
    }

    pub fn isMock(self: *const Sdk) bool {
        return self.* == .mock;
    }

    pub fn cssdkVersion(self: *const Sdk, allocator: std.mem.Allocator) ![]u8 {
        switch (self.*) {
            .real => |r| {
                var buf: [128]u8 = @splat(0);
                r.atrust_get_cssdk_version(&buf);
                const slice = std.mem.sliceTo(&buf, 0);
                return try allocator.dupe(u8, slice);
            },
            .mock => return try allocator.dupe(u8, "mock-cssdk-2.5.16.50"),
        }
    }

    pub fn errorString(self: *const Sdk, allocator: std.mem.Allocator, code: i32) ![]u8 {
        switch (self.*) {
            .real => |r| {
                const ptr = r.atrust_error_string(@intCast(code));
                return try allocator.dupe(u8, std.mem.span(ptr));
            },
            .mock => {
                const msg: []const u8 = switch (code) {
                    0 => "OK",
                    -2 => "invalid server address",
                    10001 => "invalid credentials or verification code",
                    10002 => "captcha verification required",
                    10003 => "captcha code mismatch",
                    else => "mock sdk error",
                };
                return try allocator.dupe(u8, msg);
            },
        }
    }

    pub fn ensureInitial(self: *Sdk, allocator: std.mem.Allocator, server: []const u8) !i32 {
        if (server.len == 0) return -2;
        switch (self.*) {
            .real => |*r| {
                if (r.initialized_server) |cur| {
                    if (std.mem.eql(u8, cur, server)) return 0;
                    r.atrust_uninitial();
                    allocator.free(cur);
                    r.initialized_server = null;
                }
                const server_z = try allocator.dupeSentinel(u8, server, 0);
                defer allocator.free(server_z);
                const rc: i32 = @intCast(r.atrust_initial(server_z.ptr));
                if (rc == 0) {
                    r.initialized_server = try allocator.dupe(u8, server);
                }
                return rc;
            },
            .mock => |*m| {
                if (m.initialized_server) |cur| {
                    if (std.mem.eql(u8, cur, server)) return 0;
                    allocator.free(cur);
                    m.initialized_server = null;
                }
                m.initialized_server = try allocator.dupe(u8, server);
                return 0;
            },
        }
    }

    pub fn resetSession(self: *Sdk, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .real => |*r| {
                if (r.initialized_server) |cur| {
                    r.atrust_uninitial();
                    allocator.free(cur);
                    r.initialized_server = null;
                }
            },
            .mock => |*m| {
                if (m.initialized_server) |cur| {
                    allocator.free(cur);
                    m.initialized_server = null;
                }
                m.connected = false;
                m.user_status = 0;
                m.tunnel_status = 0;
                m.captcha_solved = false;
            },
        }
    }

    pub fn queryStatus(self: *Sdk, allocator: std.mem.Allocator, server: []const u8) !StatusSnapshot {
        switch (self.*) {
            .real => |*r| {
                if (server.len > 0) {
                    const init_rc = try self.ensureInitial(allocator, server);
                    if (init_rc != 0) {
                        return .{ .sdk_code = init_rc };
                    }
                } else if (r.initialized_server == null) {
                    return .{ .sdk_code = -2 };
                }

                var out: ?*anyopaque = null;
                const rc: i32 = @intCast(r.atrust_sync_query_status(&out));
                defer if (out) |p| r.atrust_free(p);
                if (rc == 0) {
                    if (out) |p| {
                        const st: *const StatusOut = @ptrCast(@alignCast(p));
                        return .{
                            .sdk_code = 0,
                            .user_status = st.user_status,
                            .tunnel_status = st.tunnel_status,
                            .connected = st.tunnel_status == 2,
                        };
                    }
                }
                return .{ .sdk_code = rc };
            },
            .mock => |m| {
                if (server.len > 0 and m.initialized_server == null) {
                    _ = try self.ensureInitial(allocator, server);
                }
                return .{
                    .sdk_code = 0,
                    .user_status = self.mock.user_status,
                    .tunnel_status = self.mock.tunnel_status,
                    .connected = self.mock.connected,
                };
            },
        }
    }

    pub fn loginByPwd(
        self: *Sdk,
        allocator: std.mem.Allocator,
        server: []const u8,
        username: []const u8,
        password: []const u8,
        skip_secondary: bool,
    ) !LoginResult {
        const init_rc = try self.ensureInitial(allocator, server);
        if (init_rc != 0) {
            return .{
                .rc = init_rc,
                .next_auth = .unsupported,
                .error_message = try self.errorString(allocator, init_rc),
            };
        }

        switch (self.*) {
            .real => |r| {
                const user_z = try allocator.dupeSentinel(u8, username, 0);
                defer allocator.free(user_z);
                const pass_z = try allocator.dupeSentinel(u8, password, 0);
                defer allocator.free(pass_z);

                var next_raw: c_int = 0;
                var out: ?*anyopaque = null;
                const rc: i32 = @intCast(r.atrust_sync_login_by_pwd(
                    user_z.ptr,
                    pass_z.ptr,
                    if (skip_secondary) 1 else 0,
                    &next_raw,
                    &out,
                ));
                defer if (out) |p| r.atrust_free(p);

                const next_auth = AuthType.fromRaw(@intCast(next_raw));
                return try self.buildRealLoginResult(allocator, rc, next_auth, out);
            },
            .mock => |*m| {
                if (username.len == 0 or password.len == 0) {
                    return .{
                        .rc = 10001,
                        .next_auth = .password,
                        .error_message = try allocator.dupe(u8, "username or password empty"),
                    };
                }
                m.scenario = MockSdk.detectScenario(username);
                m.connected = false;
                m.user_status = 1;
                m.tunnel_status = 0;

                if (m.scenario == .captcha_then_sms and !m.captcha_solved) {
                    return .{
                        .rc = 10002,
                        .next_auth = .captcha,
                        .error_message = try allocator.dupe(u8, "graphCheckCodeEnable: captcha required before password login"),
                    };
                }

                switch (m.scenario) {
                    .direct => {
                        m.connected = true;
                        m.user_status = 2;
                        m.tunnel_status = 2;
                        return .{
                            .rc = 0,
                            .next_auth = .ok,
                            .ticket_or_data = try allocator.dupe(u8, "mock-sid-ticket-ok"),
                        };
                    },
                    .sms, .captcha_then_sms => {
                        return .{
                            .rc = 0,
                            .next_auth = .sms,
                            .phone_hint = try allocator.dupe(u8, "138****8899"),
                            .error_message = try allocator.dupe(u8, "SMS verification required"),
                        };
                    },
                    .totp => {
                        return .{
                            .rc = 0,
                            .next_auth = .totp,
                            .error_message = try allocator.dupe(u8, "6-digit TOTP code required"),
                        };
                    },
                    .radius => {
                        return .{
                            .rc = 0,
                            .next_auth = .radius,
                            .error_message = try allocator.dupe(u8, "Radius token required"),
                        };
                    },
                    .unsupported => {
                        return .{
                            .rc = 0,
                            .next_auth = .unsupported,
                            .error_message = try allocator.dupe(u8, "Interactive SSO / QR portal required"),
                        };
                    },
                }
            },
        }
    }

    pub fn fetchSms(self: *Sdk, allocator: std.mem.Allocator) !SmsFetchResult {
        switch (self.*) {
            .real => |r| {
                var out: ?*anyopaque = null;
                const rc: i32 = @intCast(r.atrust_sync_fetch_sms(&out));
                defer if (out) |p| r.atrust_free(p);
                if (rc == 0) {
                    if (out) |p| {
                        const s: *const FetchSmsOut = @ptrCast(@alignCast(p));
                        const phone_slice = std.mem.sliceTo(&s.phone, 0);
                        return .{
                            .rc = 0,
                            .countdown = s.countdown,
                            .phone_hint = if (phone_slice.len > 0) try allocator.dupe(u8, phone_slice) else null,
                        };
                    }
                    return .{ .rc = 0 };
                }
                return .{
                    .rc = rc,
                    .error_message = try self.errorString(allocator, rc),
                };
            },
            .mock => |*m| {
                m.sms_sent_count += 1;
                return .{
                    .rc = 0,
                    .countdown = 60,
                    .phone_hint = try allocator.dupe(u8, "138****8899 (mock code: 123456)"),
                };
            },
        }
    }

    pub fn loginBySms(self: *Sdk, allocator: std.mem.Allocator, code: []const u8) !LoginResult {
        switch (self.*) {
            .real => |r| {
                const code_z = try allocator.dupeSentinel(u8, code, 0);
                defer allocator.free(code_z);
                var next_raw: c_int = 0;
                var out: ?*anyopaque = null;
                const rc: i32 = @intCast(r.atrust_sync_login_by_sms(code_z.ptr, &next_raw, &out));
                defer if (out) |p| r.atrust_free(p);
                return try self.buildRealLoginResult(allocator, rc, AuthType.fromRaw(@intCast(next_raw)), out);
            },
            .mock => |*m| {
                if (!std.mem.eql(u8, code, m.expected_sms)) {
                    return .{
                        .rc = 10001,
                        .next_auth = .sms,
                        .phone_hint = try allocator.dupe(u8, "138****8899"),
                        .error_message = try allocator.dupe(u8, "invalid SMS code (mock expects 123456)"),
                    };
                }
                m.connected = true;
                m.user_status = 2;
                m.tunnel_status = 2;
                return .{
                    .rc = 0,
                    .next_auth = .ok,
                    .ticket_or_data = try allocator.dupe(u8, "mock-sid-sms-ok"),
                };
            },
        }
    }

    pub fn loginByTotp(self: *Sdk, allocator: std.mem.Allocator, token: []const u8) !LoginResult {
        switch (self.*) {
            .real => |r| {
                const token_z = try allocator.dupeSentinel(u8, token, 0);
                defer allocator.free(token_z);
                var next_raw: c_int = 0;
                var out: ?*anyopaque = null;
                const rc: i32 = @intCast(r.atrust_sync_login_by_totp(token_z.ptr, &next_raw, &out));
                defer if (out) |p| r.atrust_free(p);
                return try self.buildRealLoginResult(allocator, rc, AuthType.fromRaw(@intCast(next_raw)), out);
            },
            .mock => |*m| {
                if (!std.mem.eql(u8, token, m.expected_totp)) {
                    return .{
                        .rc = 10001,
                        .next_auth = .totp,
                        .error_message = try allocator.dupe(u8, "invalid TOTP token (mock expects 654321)"),
                    };
                }
                m.connected = true;
                m.user_status = 2;
                m.tunnel_status = 2;
                return .{
                    .rc = 0,
                    .next_auth = .ok,
                    .ticket_or_data = try allocator.dupe(u8, "mock-sid-totp-ok"),
                };
            },
        }
    }

    pub fn loginByRadius(self: *Sdk, allocator: std.mem.Allocator, token: []const u8) !LoginResult {
        switch (self.*) {
            .real => |r| {
                const token_z = try allocator.dupeSentinel(u8, token, 0);
                defer allocator.free(token_z);
                var next_raw: c_int = 0;
                var out: ?*anyopaque = null;
                const rc: i32 = @intCast(r.atrust_sync_login_by_radius(token_z.ptr, &next_raw, &out));
                defer if (out) |p| r.atrust_free(p);
                return try self.buildRealLoginResult(allocator, rc, AuthType.fromRaw(@intCast(next_raw)), out);
            },
            .mock => |*m| {
                if (!std.mem.eql(u8, token, m.expected_radius)) {
                    return .{
                        .rc = 10001,
                        .next_auth = .radius,
                        .error_message = try allocator.dupe(u8, "invalid Radius token (mock expects rad-ok)"),
                    };
                }
                m.connected = true;
                m.user_status = 2;
                m.tunnel_status = 2;
                return .{
                    .rc = 0,
                    .next_auth = .ok,
                    .ticket_or_data = try allocator.dupe(u8, "mock-sid-radius-ok"),
                };
            },
        }
    }

    pub fn fetchCaptcha(self: *Sdk, allocator: std.mem.Allocator, server: []const u8) !CaptchaFetchResult {
        switch (self.*) {
            .real => {
                if (server.len > 0) {
                    _ = try self.ensureInitial(allocator, server);
                }
                var resp = try self.commonHttpRequest(allocator, "/passport/v1/public/checkCode", "{}");
                defer resp.deinit(allocator);
                if (resp.rc != 0) {
                    return .{
                        .rc = resp.rc,
                        .mime = try allocator.dupe(u8, ""),
                        .image_data = try allocator.dupe(u8, ""),
                        .error_message = if (resp.error_message) |m| try allocator.dupe(u8, m) else null,
                    };
                }
                const body = resp.body orelse "";
                return .{
                    .rc = 0,
                    .mime = try allocator.dupe(u8, "application/json"),
                    .image_data = try allocator.dupe(u8, body),
                };
            },
            .mock => |*m| {
                m.captcha_seq += 1;
                const svg = try std.fmt.allocPrint(
                    allocator,
                    "<svg xmlns='http://www.w3.org/2000/svg' width='140' height='46' viewBox='0 0 140 46'>" ++
                        "<rect width='140' height='46' rx='6' fill='#0f172a'/>" ++
                        "<line x1='8' y1='14' x2='130' y2='34' stroke='#38bdf8' stroke-width='1.5' opacity='0.5'/>" ++
                        "<line x1='12' y1='38' x2='128' y2='10' stroke='#a855f7' stroke-width='1.5' opacity='0.5'/>" ++
                        "<text x='70' y='31' text-anchor='middle' font-family='monospace' font-size='24' font-weight='bold' letter-spacing='6' fill='#f8fafc'>{s}</text>" ++
                        "</svg>",
                    .{m.expected_captcha},
                );
                defer allocator.free(svg);

                const enc_len = std.base64.standard.Encoder.calcSize(svg.len);
                const b64 = try allocator.alloc(u8, enc_len);
                _ = std.base64.standard.Encoder.encode(b64, svg);

                return .{
                    .rc = 0,
                    .mime = try allocator.dupe(u8, "image/svg+xml"),
                    .image_data = b64,
                    .captcha_id = try std.fmt.allocPrint(allocator, "mock-cap-{d}", .{m.captcha_seq}),
                };
            },
        }
    }

    pub fn checkCaptcha(self: *Sdk, allocator: std.mem.Allocator, code: []const u8) !LoginResult {
        switch (self.*) {
            .real => {
                var payload: std.ArrayList(u8) = .empty;
                defer payload.deinit(allocator);
                try payload.appendSlice(allocator, "{\"graphCheckCode\":");
                try appendJsonString(&payload, allocator, code);
                try payload.appendSlice(allocator, "}");
                var resp = try self.commonHttpRequest(allocator, "/passport/v1/user/checkCode", payload.items);
                defer resp.deinit(allocator);
                const ok_http = resp.rc == 0 and resp.http_code >= 200 and resp.http_code < 300;
                return .{
                    .rc = if (ok_http) 0 else if (resp.rc != 0) resp.rc else resp.http_code,
                    .next_auth = if (ok_http) .password else .captcha,
                    .ticket_or_data = if (resp.body) |b| try allocator.dupe(u8, b) else null,
                    .error_message = if (resp.error_message) |e| try allocator.dupe(u8, e) else null,
                };
            },
            .mock => |*m| {
                if (!std.mem.eql(u8, code, m.expected_captcha)) {
                    return .{
                        .rc = 10003,
                        .next_auth = .captcha,
                        .error_message = try allocator.dupe(u8, "invalid graphic captcha (mock expects 4829)"),
                    };
                }
                m.captcha_solved = true;
                return .{
                    .rc = 0,
                    .next_auth = .password,
                    .ticket_or_data = try allocator.dupe(u8, "captcha verified"),
                };
            },
        }
    }

    pub fn logout(self: *Sdk) i32 {
        switch (self.*) {
            .real => |r| return @intCast(r.atrust_sync_logout()),
            .mock => |*m| {
                m.connected = false;
                m.user_status = 0;
                m.tunnel_status = 0;
                m.captcha_solved = false;
                return 0;
            },
        }
    }

    pub fn commonHttpRequest(self: *Sdk, allocator: std.mem.Allocator, url: []const u8, body: []const u8) !HttpResp {
        switch (self.*) {
            .real => |r| {
                const url_z = try allocator.dupeSentinel(u8, url, 0);
                defer allocator.free(url_z);
                const body_z = try allocator.dupeSentinel(u8, body, 0);
                defer allocator.free(body_z);

                var out: ?*anyopaque = null;
                const rc: i32 = @intCast(r.atrust_common_http_request(url_z.ptr, body_z.ptr, &out));
                defer if (out) |p| r.atrust_free(p);

                if (rc == 0) {
                    if (out) |p| {
                        const res: *const CommonHttpOut = @ptrCast(@alignCast(p));
                        return .{
                            .rc = 0,
                            .http_code = res.http_code,
                            .headers = if (res.headers) |h| try allocator.dupe(u8, std.mem.span(h)) else null,
                            .body = if (res.body) |b| try allocator.dupe(u8, std.mem.span(b)) else null,
                        };
                    }
                    return .{ .rc = 0 };
                }
                return .{
                    .rc = rc,
                    .error_message = try self.errorString(allocator, rc),
                };
            },
            .mock => {
                return .{
                    .rc = 0,
                    .http_code = 200,
                    .body = try allocator.dupe(u8, "{\"code\":0,\"msg\":\"mock ok\"}"),
                };
            },
        }
    }

    fn buildRealLoginResult(
        self: *const Sdk,
        allocator: std.mem.Allocator,
        rc: i32,
        next_auth: AuthType,
        out: ?*anyopaque,
    ) !LoginResult {
        var result: LoginResult = .{
            .rc = rc,
            .next_auth = next_auth,
        };
        if (rc != 0) {
            if (out) |p| {
                const err_out: *const CommonErrorOut = @ptrCast(@alignCast(p));
                if (err_out.msg) |m| {
                    const msg_slice = std.mem.span(m);
                    if (msg_slice.len > 0) {
                        result.error_message = try allocator.dupe(u8, msg_slice);
                    }
                }
            }
            if (result.error_message == null) {
                result.error_message = try self.errorString(allocator, rc);
            }
            if (result.error_message) |msg| {
                if (std.ascii.findIgnoreCase(msg, "checkcode") != null or
                    std.ascii.findIgnoreCase(msg, "captcha") != null)
                {
                    result.next_auth = .captcha;
                }
            }
            return result;
        }
        if (out) |p| {
            switch (next_auth) {
                .ok => {
                    const s = std.mem.span(@as([*:0]const u8, @ptrCast(p)));
                    result.ticket_or_data = try allocator.dupe(u8, s);
                },
                .sms => {
                    const sms_out: *const SmsAuthOut = @ptrCast(@alignCast(p));
                    const phone = std.mem.sliceTo(&sms_out.phone, 0);
                    if (phone.len > 0) {
                        result.phone_hint = try allocator.dupe(u8, phone);
                    }
                    if (sms_out.msg) |msg| {
                        const msg_slice = std.mem.span(msg);
                        if (msg_slice.len > 0 and result.error_message == null) {
                            result.error_message = try allocator.dupe(u8, msg_slice);
                        }
                    }
                },
                else => {},
            }
        }
        return result;
    }
};

fn appendJsonString(out: *std.ArrayList(u8), allocator: std.mem.Allocator, s: []const u8) !void {
    try out.append(allocator, '"');
    for (s) |ch| {
        switch (ch) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            else => if (ch < 0x20) {
                const esc = try std.fmt.allocPrint(allocator, "\\u{x:0>4}", .{ch});
                defer allocator.free(esc);
                try out.appendSlice(allocator, esc);
            } else {
                try out.append(allocator, ch);
            },
        }
    }
    try out.append(allocator, '"');
}

pub fn sdkCheck(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    var sdk = try Sdk.initReal(path, allocator);
    defer sdk.deinit(allocator);
    const ver = try sdk.cssdkVersion(allocator);
    defer allocator.free(ver);
    return try std.fmt.allocPrint(allocator, "dlopen=OK symbols=14 cssdk_version={s}", .{ver});
}

test "mock sdk login flows" {
    const alloc = std.testing.allocator;
    var sdk = Sdk.initMock();
    defer sdk.deinit(alloc);

    var r1 = try sdk.loginByPwd(alloc, "https://vpn.example.com", "alice-sms", "secret", false);
    defer r1.deinit(alloc);
    try std.testing.expectEqual(@as(i32, 0), r1.rc);
    try std.testing.expectEqual(AuthType.sms, r1.next_auth);

    var sms_bad = try sdk.loginBySms(alloc, "000000");
    defer sms_bad.deinit(alloc);
    try std.testing.expect(sms_bad.rc != 0);

    var sms_ok = try sdk.loginBySms(alloc, "123456");
    defer sms_ok.deinit(alloc);
    try std.testing.expectEqual(@as(i32, 0), sms_ok.rc);
    try std.testing.expectEqual(AuthType.ok, sms_ok.next_auth);

    const st = try sdk.queryStatus(alloc, "https://vpn.example.com");
    try std.testing.expect(st.connected);
}
