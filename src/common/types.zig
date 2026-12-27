const std = @import("std");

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
