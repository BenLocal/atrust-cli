const std = @import("std");
const c_api = @import("c_api.zig");
const atrust_portal = @import("atrust_portal.zig");

pub const DEFAULT_CORE_PORT: u16 = atrust_portal.DEFAULT_CORE_PORT;

pub const AuthType = enum(i32) {
    ok = 0,
    password = 1,
    sms = 2,
    common = 3,
    radius = 4,
    totp = 5,
    captcha = 100,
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
    real: atrust_portal.AtrustPortal,
    mock: MockSdk,

    pub fn initReal(core_port: u16) !Sdk {
        return .{ .real = try atrust_portal.AtrustPortal.init(core_port) };
    }

    pub fn initMock() Sdk {
        return .{ .mock = .{} };
    }

    pub fn deinit(self: *Sdk, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .real => |*r| r.deinit(allocator),
            .mock => |*m| m.deinit(allocator),
        }
    }

    pub fn isMock(self: *const Sdk) bool {
        return self.* == .mock;
    }

    pub fn cssdkVersion(self: *const Sdk, allocator: std.mem.Allocator) ![]u8 {
        return switch (self.*) {
            .real => |*r| try r.version(allocator),
            .mock => try allocator.dupe(u8, "mock-atrust-core-https"),
        };
    }

    pub fn resetSession(self: *Sdk, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .real => |*r| r.resetAuthState(allocator),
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
            .real => |*r| return try r.queryStatus(allocator, server),
            .mock => |*m| {
                if (server.len > 0 and m.initialized_server == null) {
                    m.initialized_server = try allocator.dupe(u8, server);
                }
                return .{
                    .sdk_code = 0,
                    .user_status = m.user_status,
                    .tunnel_status = m.tunnel_status,
                    .connected = m.connected,
                };
            },
        }
    }

    fn waitForTunnelReady(self: *Sdk, allocator: std.mem.Allocator, server: []const u8) void {
        if (server.len == 0) return;
        var attempt: usize = 0;
        while (attempt < 20) : (attempt += 1) {
            const snap = self.queryStatus(allocator, server) catch return;
            if (snap.connected) return;
            c_api.sleepMs(250);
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
        switch (self.*) {
            .real => |*r| {
                const res = try r.loginByPwd(allocator, server, username, password, skip_secondary);
                if (res.rc == 0 and res.next_auth == .ok) {
                    self.waitForTunnelReady(allocator, server);
                }
                return res;
            },
            .mock => |*m| {
                if (server.len == 0) {
                    return .{
                        .rc = -2,
                        .next_auth = .unsupported,
                        .error_message = try allocator.dupe(u8, "invalid server address"),
                    };
                }
                if (m.initialized_server == null or !std.mem.eql(u8, m.initialized_server.?, server)) {
                    if (m.initialized_server) |old| allocator.free(old);
                    m.initialized_server = try allocator.dupe(u8, server);
                }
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
                        .rc = 75500000,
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
            .real => |*r| return try r.portalFetchSms(allocator),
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

    fn waitRealSecondaryReady(self: *Sdk, allocator: std.mem.Allocator) void {
        const srv = switch (self.*) {
            .real => |*r| if (r.server_url) |s| allocator.dupe(u8, s) catch return else return,
            .mock => return,
        };
        defer allocator.free(srv);
        self.waitForTunnelReady(allocator, srv);
    }

    pub fn loginBySms(self: *Sdk, allocator: std.mem.Allocator, code: []const u8) !LoginResult {
        switch (self.*) {
            .real => |*r| {
                const res = try r.portalLoginBySms(allocator, code);
                if (res.rc == 0 and res.next_auth == .ok) self.waitRealSecondaryReady(allocator);
                return res;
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
            .real => |*r| {
                const res = try r.portalLoginByTotp(allocator, token);
                if (res.rc == 0 and res.next_auth == .ok) self.waitRealSecondaryReady(allocator);
                return res;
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
            .real => |*r| {
                const res = try r.portalLoginByRadius(allocator, token);
                if (res.rc == 0 and res.next_auth == .ok) self.waitRealSecondaryReady(allocator);
                return res;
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
            .real => |*r| return try r.fetchCaptcha(allocator, server),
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
            .real => |*r| return try r.queueCaptcha(allocator, code),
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

    pub fn logout(self: *Sdk, allocator: std.mem.Allocator) i32 {
        switch (self.*) {
            .real => |*r| return r.logout(allocator),
            .mock => |*m| {
                m.connected = false;
                m.user_status = 0;
                m.tunnel_status = 0;
                m.captcha_solved = false;
                return 0;
            },
        }
    }
};

pub fn sdkCheck(allocator: std.mem.Allocator, core_port: u16) ![]u8 {
    return try atrust_portal.check(allocator, core_port);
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
