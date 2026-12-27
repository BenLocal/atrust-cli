const std = @import("std");
const c_api = @import("c_api.zig");
const sdk_mod = @import("sdk.zig");
const backend_mod = @import("backend.zig");

pub const AuthStage = enum {
    idle,
    connecting,
    need_captcha,
    need_sms,
    need_totp,
    need_radius,
    need_human,
    connected,
    err,

    pub fn name(self: AuthStage) []const u8 {
        return switch (self) {
            .idle => "idle",
            .connecting => "connecting",
            .need_captcha => "need_captcha",
            .need_sms => "need_sms",
            .need_totp => "need_totp",
            .need_radius => "need_radius",
            .need_human => "need_human",
            .connected => "connected",
            .err => "error",
        };
    }

    pub fn needsInteraction(self: AuthStage) bool {
        return switch (self) {
            .need_captcha, .need_sms, .need_totp, .need_radius, .need_human => true,
            else => false,
        };
    }
};

pub const Config = struct {
    backend: backend_mod.BackendKind = .atrust,
    server: []const u8 = "",
    web_listen: []const u8 = "127.0.0.1",
    web_port: u16 = 8080,
    socks_listen: []const u8 = "127.0.0.1",
    socks_port: u16 = 1080,
    http_proxy_listen: []const u8 = "127.0.0.1",
    http_proxy_port: u16 = 8118,
    sdk_path: []const u8 = sdk_mod.DEFAULT_SDK_PATH,
    ecagent_port: u16 = 54530,
    mock_sdk: bool = false,
    allow_proxy_without_vpn: bool = false,
    web_token: ?[]const u8 = null,
    novnc_url: ?[]const u8 = null,
    auto_username: ?[]const u8 = null,
    auto_password: ?[]const u8 = null,
};

const MAX_LOGS = 40;

pub const AppState = struct {
    allocator: std.mem.Allocator,
    mutex: c_api.Mutex,
    backend: backend_mod.Backend,
    cfg: Config,
    proxy_ready_atomic: std.atomic.Value(bool),

    stage: AuthStage = .idle,
    connected: bool = false,
    user_status: i32 = 0,
    tunnel_status: i32 = 0,
    last_rc: i32 = 0,
    server: []u8,
    username: []u8,
    pending_password: []u8,
    skip_secondary: bool = false,
    last_message: []u8,
    phone_hint: []u8,
    captcha_mime: []u8,
    captcha_b64: []u8,
    captcha_id: []u8,
    cssdk_version: []u8,
    updated_at: i64 = 0,
    logs: [MAX_LOGS]?[]u8 = @splat(null),
    log_head: usize = 0,
    log_count: usize = 0,

    pub fn init(allocator: std.mem.Allocator, cfg: Config) !AppState {
        var backend = try backend_mod.Backend.init(
            cfg.backend,
            cfg.mock_sdk,
            cfg.sdk_path,
            cfg.ecagent_port,
            allocator,
        );
        errdefer backend.deinit(allocator);

        const ver = backend.version(allocator) catch try allocator.dupe(u8, "unknown");
        errdefer allocator.free(ver);

        var st = AppState{
            .allocator = allocator,
            .mutex = c_api.Mutex.init(),
            .backend = backend,
            .cfg = cfg,
            .proxy_ready_atomic = std.atomic.Value(bool).init(cfg.allow_proxy_without_vpn),
            .server = try allocator.dupe(u8, cfg.server),
            .username = try allocator.dupe(u8, cfg.auto_username orelse ""),
            .pending_password = try allocator.dupe(u8, cfg.auto_password orelse ""),
            .last_message = try allocator.dupe(u8, "ready"),
            .phone_hint = try allocator.dupe(u8, ""),
            .captcha_mime = try allocator.dupe(u8, ""),
            .captcha_b64 = try allocator.dupe(u8, ""),
            .captcha_id = try allocator.dupe(u8, ""),
            .cssdk_version = ver,
            .updated_at = c_api.unixTimestamp(),
        };
        st.appendLogLocked("daemon initialized");
        return st;
    }

    pub fn deinit(self: *AppState) void {
        self.mutex.lock();
        self.backend.deinit(self.allocator);
        self.allocator.free(self.server);
        self.allocator.free(self.username);
        @memset(self.pending_password, 0);
        self.allocator.free(self.pending_password);
        self.allocator.free(self.last_message);
        self.allocator.free(self.phone_hint);
        self.allocator.free(self.captcha_mime);
        self.allocator.free(self.captcha_b64);
        self.allocator.free(self.captcha_id);
        self.allocator.free(self.cssdk_version);
        for (&self.logs) |*slot| {
            if (slot.*) |line| {
                self.allocator.free(line);
                slot.* = null;
            }
        }
        self.mutex.unlock();
        self.mutex.deinit();
    }

    fn syncProxyReadyLocked(self: *AppState) void {
        self.proxy_ready_atomic.store(self.cfg.allow_proxy_without_vpn or self.connected, .release);
    }

    pub fn isProxyReady(self: *const AppState) bool {
        return self.proxy_ready_atomic.load(.acquire);
    }

    fn setSlice(self: *AppState, dst: *[]u8, val: []const u8) void {
        const copy = self.allocator.dupe(u8, val) catch return;
        self.allocator.free(dst.*);
        dst.* = copy;
    }

    fn appendLogLocked(self: *AppState, msg: []const u8) void {
        const ts = c_api.unixTimestamp();
        const line = std.fmt.allocPrint(self.allocator, "[{d}] {s}", .{ ts, msg }) catch return;
        const idx = (self.log_head + self.log_count) % MAX_LOGS;
        if (self.log_count == MAX_LOGS) {
            if (self.logs[self.log_head]) |old| self.allocator.free(old);
            self.logs[self.log_head] = line;
            self.log_head = (self.log_head + 1) % MAX_LOGS;
        } else {
            self.logs[idx] = line;
            self.log_count += 1;
        }
        self.updated_at = ts;
    }

    pub fn addLog(self: *AppState, comptime fmt: []const u8, args: anytype) void {
        const msg = std.fmt.allocPrint(self.allocator, fmt, args) catch return;
        defer self.allocator.free(msg);
        self.mutex.lock();
        defer self.mutex.unlock();
        self.appendLogLocked(msg);
    }

    pub fn refreshStatus(self: *AppState) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.refreshStatusLocked();
    }

    fn refreshStatusLocked(self: *AppState) void {
        if (self.server.len == 0) return;
        const snap = self.backend.queryStatus(self.allocator, self.server) catch return;
        self.user_status = snap.user_status;
        self.tunnel_status = snap.tunnel_status;
        self.connected = snap.connected;
        if (snap.connected) {
            self.stage = .connected;
        } else if (self.stage == .connected and snap.sdk_code == 0) {
            self.stage = .idle;
            self.setSlice(&self.last_message, "tunnel disconnected");
            self.appendLogLocked("tunnel disconnected");
        }
        self.syncProxyReadyLocked();
        self.updated_at = c_api.unixTimestamp();
    }

    pub fn login(
        self: *AppState,
        server_in: ?[]const u8,
        username: []const u8,
        password: []const u8,
        skip_secondary: bool,
    ) !void {
        self.mutex.lock();
        defer self.mutex.unlock();

        if (server_in) |s| {
            if (s.len > 0) self.setSlice(&self.server, s);
        }
        if (self.server.len == 0) {
            self.stage = .err;
            self.last_rc = -2;
            self.setSlice(&self.last_message, "server URL is required");
            self.appendLogLocked("login failed: missing server URL");
            return;
        }
        if (username.len > 0) self.setSlice(&self.username, username);
        if (password.len > 0) self.setSlice(&self.pending_password, password);
        self.skip_secondary = skip_secondary;
        self.connected = false;
        self.syncProxyReadyLocked();
        self.stage = .connecting;
        self.setSlice(&self.last_message, "authenticating with password...");
        self.appendLogLocked("starting password login");

        var res = try self.backend.loginByPwd(
            self.allocator,
            self.server,
            self.username,
            self.pending_password,
            skip_secondary,
        );
        defer res.deinit(self.allocator);

        self.applyLoginResultLocked(&res, true);
    }

    pub fn sendSms(self: *AppState) !void {
        self.mutex.lock();
        defer self.mutex.unlock();

        var res = try self.backend.fetchSms(self.allocator);
        defer res.deinit(self.allocator);

        self.last_rc = res.rc;
        if (res.phone_hint) |p| self.setSlice(&self.phone_hint, p);
        if (res.rc == 0) {
            self.stage = .need_sms;
            const msg = std.fmt.allocPrint(
                self.allocator,
                "SMS verification code requested (cooldown {d}s)",
                .{res.countdown},
            ) catch return;
            defer self.allocator.free(msg);
            self.setSlice(&self.last_message, msg);
            self.appendLogLocked(msg);
        } else {
            const err_msg = res.error_message orelse "failed to request SMS code";
            self.setSlice(&self.last_message, err_msg);
            self.appendLogLocked(err_msg);
        }
    }

    pub fn submitSms(self: *AppState, code: []const u8) !void {
        self.mutex.lock();
        defer self.mutex.unlock();

        var res = try self.backend.loginBySms(self.allocator, code);
        defer res.deinit(self.allocator);
        self.applyLoginResultLocked(&res, false);
    }

    pub fn submitTotp(self: *AppState, token: []const u8) !void {
        self.mutex.lock();
        defer self.mutex.unlock();

        var res = try self.backend.loginByTotp(self.allocator, token);
        defer res.deinit(self.allocator);
        self.applyLoginResultLocked(&res, false);
    }

    pub fn submitRadius(self: *AppState, token: []const u8) !void {
        self.mutex.lock();
        defer self.mutex.unlock();

        var res = try self.backend.loginByRadius(self.allocator, token);
        defer res.deinit(self.allocator);
        self.applyLoginResultLocked(&res, false);
    }

    pub fn fetchCaptcha(self: *AppState) !void {
        self.mutex.lock();
        defer self.mutex.unlock();

        var cap = try self.backend.fetchCaptcha(self.allocator, self.server);
        defer cap.deinit(self.allocator);

        self.last_rc = cap.rc;
        if (cap.rc == 0) {
            self.setSlice(&self.captcha_mime, cap.mime);
            self.setSlice(&self.captcha_b64, cap.image_data);
            self.setSlice(&self.captcha_id, cap.captcha_id orelse "");
            self.stage = .need_captcha;
            self.setSlice(&self.last_message, "graphic captcha fetched; enter code in Web UI");
            self.appendLogLocked("fetched graphic captcha");
        } else {
            const msg = cap.error_message orelse "failed to fetch graphic captcha";
            self.setSlice(&self.last_message, msg);
            self.appendLogLocked(msg);
        }
    }

    pub fn submitCaptcha(self: *AppState, code: []const u8) !void {
        self.mutex.lock();
        defer self.mutex.unlock();

        var chk = try self.backend.checkCaptcha(self.allocator, code);
        defer chk.deinit(self.allocator);

        self.last_rc = chk.rc;
        if (chk.rc != 0) {
            self.stage = .need_captcha;
            self.setSlice(&self.last_message, chk.error_message orelse "captcha check failed");
            self.appendLogLocked("graphic captcha verification failed");
            return;
        }

        self.setSlice(&self.captcha_b64, "");
        self.setSlice(&self.captcha_mime, "");
        self.appendLogLocked("graphic captcha verified");

        if (self.username.len > 0 and self.pending_password.len > 0 and self.server.len > 0) {
            var res = try self.backend.loginByPwd(
                self.allocator,
                self.server,
                self.username,
                self.pending_password,
                self.skip_secondary,
            );
            defer res.deinit(self.allocator);
            self.applyLoginResultLocked(&res, true);
        } else {
            self.stage = .idle;
            self.setSlice(&self.last_message, "captcha verified; submit username & password");
        }
    }

    pub fn logout(self: *AppState) void {
        self.mutex.lock();
        defer self.mutex.unlock();

        self.last_rc = self.backend.logout(self.allocator);
        self.connected = false;
        self.syncProxyReadyLocked();
        self.user_status = 0;
        self.tunnel_status = 0;
        self.stage = .idle;
        @memset(self.pending_password, 0);
        self.setSlice(&self.pending_password, "");
        self.setSlice(&self.phone_hint, "");
        self.setSlice(&self.captcha_b64, "");
        self.setSlice(&self.last_message, "logged out");
        self.appendLogLocked("logged out");
    }

    fn applyLoginResultLocked(self: *AppState, res: *const sdk_mod.LoginResult, from_pwd: bool) void {
        self.last_rc = res.rc;
        if (res.phone_hint) |p| self.setSlice(&self.phone_hint, p);

        if (res.rc == 0) {
            switch (res.next_auth) {
                .ok => {
                    self.connected = true;
                    self.syncProxyReadyLocked();
                    self.user_status = 2;
                    self.tunnel_status = 2;
                    self.stage = .connected;
                    @memset(self.pending_password, 0);
                    self.setSlice(&self.pending_password, "");
                    self.setSlice(&self.last_message, "connected and tunnel is ready");
                    self.appendLogLocked("login succeeded; tunnel connected");
                    return;
                },
                .sms => {
                    self.stage = .need_sms;
                    self.setSlice(&self.last_message, "SMS verification required");
                    self.appendLogLocked("challenge: need_sms");
                    return;
                },
                .totp => {
                    self.stage = .need_totp;
                    self.setSlice(&self.last_message, "6-digit TOTP code required");
                    self.appendLogLocked("challenge: need_totp");
                    return;
                },
                .radius => {
                    self.stage = .need_radius;
                    self.setSlice(&self.last_message, "Radius token required");
                    self.appendLogLocked("challenge: need_radius");
                    return;
                },
                .captcha => {
                    self.stage = .need_captcha;
                    self.setSlice(&self.last_message, "graphic captcha required");
                    self.appendLogLocked("challenge: need_captcha");
                    return;
                },
                else => {
                    self.stage = .need_human;
                    self.setSlice(&self.last_message, res.error_message orelse "interactive Web/SSO/QR verification required");
                    self.appendLogLocked("challenge: need_human");
                    return;
                },
            }
        }

        // Non-zero rc: check whether it's a captcha challenge or failed attempt.
        if (res.next_auth == .captcha) {
            self.stage = .need_captcha;
            var cap = self.backend.fetchCaptcha(self.allocator, self.server) catch null;
            if (cap) |*c_res| {
                defer c_res.deinit(self.allocator);
                if (c_res.rc == 0) {
                    self.setSlice(&self.captcha_mime, c_res.mime);
                    self.setSlice(&self.captcha_b64, c_res.image_data);
                    self.setSlice(&self.captcha_id, c_res.captcha_id orelse "");
                }
            }
            self.setSlice(&self.last_message, res.error_message orelse "graphic captcha required");
            self.appendLogLocked("challenge: graphic captcha required");
            return;
        }

        if (!from_pwd and (self.stage == .need_sms or self.stage == .need_totp or self.stage == .need_radius)) {
            // Stay in the current challenge stage so user can retry in Web UI.
            self.setSlice(&self.last_message, res.error_message orelse "verification failed, please retry");
        } else {
            self.stage = .err;
            self.setSlice(&self.last_message, res.error_message orelse "login failed");
        }
        self.appendLogLocked(self.last_message);
    }

    pub fn toJson(self: *AppState, allocator: std.mem.Allocator) ![]u8 {
        self.mutex.lock();
        defer self.mutex.unlock();

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        try out.appendSlice(allocator, "{");
        try appendJsonKv(&out, allocator, "backend", self.backend.kindName(), true);
        try out.appendSlice(allocator, ",");
        try appendJsonKv(&out, allocator, "stage", self.stage.name(), true);
        try out.appendSlice(allocator, ",\"connected\":");
        try out.appendSlice(allocator, if (self.connected) "true" else "false");
        try out.appendSlice(allocator, ",\"proxy_ready\":");
        try out.appendSlice(allocator, if (self.cfg.allow_proxy_without_vpn or self.connected) "true" else "false");
        try out.appendSlice(allocator, ",\"mock_sdk\":");
        try out.appendSlice(allocator, if (self.backend.isMock()) "true" else "false");
        try appendJsonInt(&out, allocator, ",\"user_status\"", self.user_status);
        try appendJsonInt(&out, allocator, ",\"tunnel_status\"", self.tunnel_status);
        try appendJsonInt(&out, allocator, ",\"last_rc\"", self.last_rc);
        try appendJsonInt(&out, allocator, ",\"updated_at\"", self.updated_at);
        try out.appendSlice(allocator, ",");
        try appendJsonKv(&out, allocator, "server", self.server, true);
        try out.appendSlice(allocator, ",");
        try appendJsonKv(&out, allocator, "username", self.username, true);
        try out.appendSlice(allocator, ",");
        try appendJsonKv(&out, allocator, "message", self.last_message, true);
        try out.appendSlice(allocator, ",");
        try appendJsonKv(&out, allocator, "phone_hint", self.phone_hint, true);
        try out.appendSlice(allocator, ",");
        try appendJsonKv(&out, allocator, "captcha_mime", self.captcha_mime, true);
        try out.appendSlice(allocator, ",");
        try appendJsonKv(&out, allocator, "captcha_b64", self.captcha_b64, true);
        try out.appendSlice(allocator, ",");
        try appendJsonKv(&out, allocator, "captcha_id", self.captcha_id, true);
        try out.appendSlice(allocator, ",");
        try appendJsonKv(&out, allocator, "cssdk_version", self.cssdk_version, true);
        try out.appendSlice(allocator, ",");
        try appendJsonKv(&out, allocator, "novnc_url", self.cfg.novnc_url orelse "", true);

        const socks_addr = try std.fmt.allocPrint(allocator, "{s}:{d}", .{ self.cfg.socks_listen, self.cfg.socks_port });
        defer allocator.free(socks_addr);
        const http_addr = try std.fmt.allocPrint(allocator, "{s}:{d}", .{ self.cfg.http_proxy_listen, self.cfg.http_proxy_port });
        defer allocator.free(http_addr);

        try out.appendSlice(allocator, ",");
        try appendJsonKv(&out, allocator, "socks5_proxy", socks_addr, true);
        try out.appendSlice(allocator, ",");
        try appendJsonKv(&out, allocator, "http_proxy", http_addr, true);

        try out.appendSlice(allocator, ",\"logs\":[");
        var i: usize = 0;
        while (i < self.log_count) : (i += 1) {
            if (i > 0) try out.append(allocator, ',');
            const idx = (self.log_head + i) % MAX_LOGS;
            try appendJsonString(&out, allocator, self.logs[idx] orelse "");
        }
        try out.appendSlice(allocator, "]}");
        return try out.toOwnedSlice(allocator);
    }
};

fn appendJsonInt(out: *std.ArrayList(u8), allocator: std.mem.Allocator, prefix: []const u8, val: anytype) !void {
    const s = try std.fmt.allocPrint(allocator, "{s}:{d}", .{ prefix, val });
    defer allocator.free(s);
    try out.appendSlice(allocator, s);
}

fn appendJsonKv(out: *std.ArrayList(u8), allocator: std.mem.Allocator, key: []const u8, val: []const u8, quote_val: bool) !void {
    try appendJsonString(out, allocator, key);
    try out.append(allocator, ':');
    if (quote_val) {
        try appendJsonString(out, allocator, val);
    } else {
        try out.appendSlice(allocator, val);
    }
}

pub fn appendJsonString(out: *std.ArrayList(u8), allocator: std.mem.Allocator, s: []const u8) !void {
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

test "state machine transitions across captcha and sms" {
    const alloc = std.testing.allocator;
    var st = try AppState.init(alloc, .{
        .backend = .atrust,
        .server = "https://vpn.example.com",
        .mock_sdk = true,
    });
    defer st.deinit();

    try std.testing.expect(!st.isProxyReady());
    try st.login(null, "bob-captcha", "pw123", false);
    try std.testing.expectEqual(AuthStage.need_captcha, st.stage);
    try std.testing.expect(st.captcha_b64.len > 0);
    try std.testing.expect(!st.isProxyReady());

    try st.submitCaptcha("4829");
    try std.testing.expectEqual(AuthStage.need_sms, st.stage);

    try st.sendSms();
    try std.testing.expectEqual(AuthStage.need_sms, st.stage);

    try st.submitSms("123456");
    try std.testing.expectEqual(AuthStage.connected, st.stage);
    try std.testing.expect(st.connected);
    try std.testing.expect(st.isProxyReady());

    const json = try st.toJson(alloc);
    defer alloc.free(json);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"backend\":\"atrust\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"stage\":\"connected\"") != null);

    st.logout();
    try std.testing.expect(!st.isProxyReady());
    try std.testing.expectEqual(@as(usize, 0), st.pending_password.len);
}

test "easyconnect mock state machine transitions across captcha, sms, totp, radius" {
    const alloc = std.testing.allocator;
    var st = try AppState.init(alloc, .{
        .backend = .easyconnect,
        .server = "https://vpn.example.com",
        .mock_sdk = true,
    });
    defer st.deinit();

    try st.login(null, "alice-captcha", "pw123", false);
    try std.testing.expectEqual(AuthStage.need_captcha, st.stage);
    try std.testing.expect(st.captcha_b64.len > 0);

    try st.submitCaptcha("4829");
    try std.testing.expectEqual(AuthStage.need_sms, st.stage);

    try st.submitSms("123456");
    try std.testing.expect(st.isProxyReady());

    st.logout();
    try std.testing.expect(!st.isProxyReady());

    try st.login(null, "alice-totp", "pw123", false);
    try std.testing.expectEqual(AuthStage.need_totp, st.stage);
    try st.submitTotp("654321");
    try std.testing.expectEqual(AuthStage.connected, st.stage);

    st.logout();
    try st.login(null, "alice-radius", "pw123", false);
    try std.testing.expectEqual(AuthStage.need_radius, st.stage);
    try st.submitRadius("rad-ok");
    try std.testing.expectEqual(AuthStage.connected, st.stage);

    const json = try st.toJson(alloc);
    defer alloc.free(json);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"backend\":\"easyconnect\"") != null);
}
