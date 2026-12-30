const std = @import("std");
const types = @import("common/types.zig");
const atrust_mod = @import("atrust/client.zig");
const ec_mod = @import("easyconnect/client.zig");
const qax_mod = @import("qax/client.zig");
const openvpn_mod = @import("openvpn/client.zig");

pub const BackendKind = enum {
    atrust,
    easyconnect,
    qax,
    openvpn,

    pub fn fromName(s: []const u8) ?BackendKind {
        if (std.ascii.eqlIgnoreCase(s, "atrust")) return .atrust;
        if (std.ascii.eqlIgnoreCase(s, "easyconnect") or std.ascii.eqlIgnoreCase(s, "ec")) return .easyconnect;
        if (std.ascii.eqlIgnoreCase(s, "qax") or std.ascii.eqlIgnoreCase(s, "qianxin")) return .qax;
        if (std.ascii.eqlIgnoreCase(s, "openvpn") or std.ascii.eqlIgnoreCase(s, "open-vpn")) return .openvpn;
        return null;
    }

    pub fn name(self: BackendKind) []const u8 {
        return switch (self) {
            .atrust => "atrust",
            .easyconnect => "easyconnect",
            .qax => "qax",
            .openvpn => "openvpn",
        };
    }
};

pub const Backend = union(enum) {
    atrust: atrust_mod.Sdk,
    easyconnect: ec_mod.EasyConnect,
    qax: qax_mod.Qax,
    openvpn: openvpn_mod.OpenVpn,

    pub fn init(
        allocator: std.mem.Allocator,
        kind_val: BackendKind,
        mock: bool,
        core_port: u16,
        ecagent_port: u16,
        qax_opts: qax_mod.Options,
        openvpn_opts: openvpn_mod.Options,
        state_dir: ?[]const u8,
    ) !Backend {
        return switch (kind_val) {
            .atrust => .{
                .atrust = if (mock)
                    atrust_mod.Sdk.initMock()
                else
                    try atrust_mod.Sdk.initReal(allocator, core_port, state_dir),
            },
            .easyconnect => .{
                .easyconnect = if (mock)
                    ec_mod.EasyConnect.initMock()
                else
                    try ec_mod.EasyConnect.initReal(ecagent_port),
            },
            .qax => .{
                .qax = if (mock)
                    qax_mod.Qax.initMock()
                else
                    try qax_mod.Qax.initReal(qax_opts),
            },
            .openvpn => .{ .openvpn = try openvpn_mod.OpenVpn.init(allocator, openvpn_opts) },
        };
    }

    pub fn deinit(self: *Backend, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .atrust => |*s| s.deinit(allocator),
            .easyconnect => |*e| e.deinit(allocator),
            .qax => |*q| q.deinit(allocator),
            .openvpn => |*o| o.deinit(),
        }
    }

    pub fn kind(self: *const Backend) BackendKind {
        return switch (self.*) {
            .atrust => .atrust,
            .easyconnect => .easyconnect,
            .qax => .qax,
            .openvpn => .openvpn,
        };
    }

    pub fn kindName(self: *const Backend) []const u8 {
        return self.kind().name();
    }

    pub fn isMock(self: *const Backend) bool {
        return switch (self.*) {
            .atrust => |*s| s.isMock(),
            .easyconnect => |*e| e.isMock(),
            .qax => |*q| q.isMock(),
            .openvpn => false,
        };
    }

    pub fn version(self: *const Backend, allocator: std.mem.Allocator) ![]u8 {
        return switch (self.*) {
            .atrust => |*s| try s.cssdkVersion(allocator),
            .easyconnect => |*e| try e.version(allocator),
            .qax => |*q| try q.version(allocator),
            .openvpn => |*o| try o.version(allocator),
        };
    }

    pub fn queryStatus(self: *Backend, allocator: std.mem.Allocator, server: []const u8) !types.StatusSnapshot {
        return switch (self.*) {
            .atrust => |*s| try s.queryStatus(allocator, server),
            .easyconnect => |*e| try e.queryStatus(allocator, server),
            .qax => |*q| try q.queryStatus(allocator, server),
            .openvpn => |*o| try o.queryStatus(allocator, server),
        };
    }

    pub fn keepalive(self: *Backend, allocator: std.mem.Allocator) !bool {
        return switch (self.*) {
            .atrust => true,
            .easyconnect => |*e| try e.keepalive(allocator),
            .qax => |*q| try q.keepalive(allocator),
            .openvpn => |*o| try o.keepalive(allocator),
        };
    }

    pub fn loginByPwd(
        self: *Backend,
        allocator: std.mem.Allocator,
        server: []const u8,
        username: []const u8,
        password: []const u8,
        skip_secondary: bool,
    ) !types.LoginResult {
        return switch (self.*) {
            .atrust => |*s| try s.loginByPwd(allocator, server, username, password, skip_secondary),
            .easyconnect => |*e| try e.loginByPwd(allocator, server, username, password, skip_secondary),
            .qax => |*q| try q.loginByPwd(allocator, server, username, password, skip_secondary),
            .openvpn => |*o| try o.loginByPwd(allocator, server, username, password, skip_secondary),
        };
    }

    pub fn fetchSms(self: *Backend, allocator: std.mem.Allocator) !types.SmsFetchResult {
        return switch (self.*) {
            .atrust => |*s| try s.fetchSms(allocator),
            .easyconnect => |*e| try e.fetchSms(allocator),
            .qax => |*q| try q.fetchSms(allocator),
            .openvpn => |*o| try o.fetchSms(allocator),
        };
    }

    pub fn loginBySms(self: *Backend, allocator: std.mem.Allocator, code: []const u8) !types.LoginResult {
        return switch (self.*) {
            .atrust => |*s| try s.loginBySms(allocator, code),
            .easyconnect => |*e| try e.loginBySms(allocator, code),
            .qax => |*q| try q.loginBySms(allocator, code),
            .openvpn => |*o| try o.loginBySms(allocator, code),
        };
    }

    pub fn loginByTotp(self: *Backend, allocator: std.mem.Allocator, token: []const u8) !types.LoginResult {
        return switch (self.*) {
            .atrust => |*s| try s.loginByTotp(allocator, token),
            .easyconnect => |*e| try e.loginByTotp(allocator, token),
            .qax => |*q| try q.loginByTotp(allocator, token),
            .openvpn => |*o| try o.loginByTotp(allocator, token),
        };
    }

    pub fn loginByRadius(self: *Backend, allocator: std.mem.Allocator, token: []const u8) !types.LoginResult {
        return switch (self.*) {
            .atrust => |*s| try s.loginByRadius(allocator, token),
            .easyconnect => |*e| try e.loginByRadius(allocator, token),
            .qax => |*q| try q.loginByRadius(allocator, token),
            .openvpn => |*o| try o.loginByRadius(allocator, token),
        };
    }

    pub fn fetchCaptcha(self: *Backend, allocator: std.mem.Allocator, server: []const u8) !types.CaptchaFetchResult {
        return switch (self.*) {
            .atrust => |*s| try s.fetchCaptcha(allocator, server),
            .easyconnect => |*e| try e.fetchCaptcha(allocator, server),
            .qax => |*q| try q.fetchCaptcha(allocator, server),
            .openvpn => |*o| try o.fetchCaptcha(allocator, server),
        };
    }

    pub fn checkCaptcha(self: *Backend, allocator: std.mem.Allocator, code: []const u8) !types.LoginResult {
        return switch (self.*) {
            .atrust => |*s| try s.checkCaptcha(allocator, code),
            .easyconnect => |*e| try e.checkCaptcha(allocator, code),
            .qax => |*q| try q.checkCaptcha(allocator, code),
            .openvpn => |*o| try o.checkCaptcha(allocator, code),
        };
    }

    pub fn logout(self: *Backend, allocator: std.mem.Allocator) i32 {
        return switch (self.*) {
            .atrust => |*s| s.logout(allocator),
            .easyconnect => |*e| e.logout(allocator),
            .qax => |*q| q.logout(allocator),
            .openvpn => |*o| o.logout(allocator),
        };
    }
};
