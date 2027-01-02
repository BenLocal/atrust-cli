const std = @import("std");
const c_api = @import("c_api.zig");
const types = @import("types.zig");
const atrust_mod = @import("../atrust/client.zig");
const qax_mod = @import("../qax/client.zig");
const openvpn_mod = @import("../openvpn/client.zig");
const backend_mod = @import("../backend.zig");
const proxy_mod = @import("proxy.zig");
const tls_http = @import("tls_http.zig");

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
    core_port: u16 = atrust_mod.DEFAULT_CORE_PORT,
    ecagent_port: u16 = 54530,
    qax: qax_mod.Options = .{},
    openvpn: openvpn_mod.Options = .{},
    mock_sdk: bool = false,
    allow_proxy_without_vpn: bool = false,
    web_token: ?[]const u8 = null,
    novnc_url: ?[]const u8 = null,
    auto_username: ?[]const u8 = null,
    auto_password: ?[]const u8 = null,
    keepalive_target: ?[]const u8 = null,
    keepalive_interval_sec: u32 = 60,
    auto_reconnect: bool = false,
    notify_webhook: ?[]const u8 = null,
    state_dir: ?[]const u8 = null,
};

const MAX_LOGS = 40;
const MAX_WEBHOOK_WORKERS: usize = 8;
const PORTAL_KEEPALIVE_INTERVAL_SEC: i64 = 45;
const MAX_RECONNECT_ATTEMPTS: u32 = 5;

fn reconnectBackoffSec(attempt: u32) i64 {
    return switch (attempt) {
        0, 1 => 10,
        2 => 30,
        3 => 60,
        else => 120,
    };
}

fn isFatalAuthError(rc: i32, msg: []const u8) bool {
    switch (rc) {
        20004, 20009, 20013, 20020, 20042, 20046, 20056 => return true,
        else => {},
    }
    if (std.ascii.findIgnoreCase(msg, "invalid username") != null) return true;
    if (std.ascii.findIgnoreCase(msg, "locked") != null) return true;
    if (std.ascii.findIgnoreCase(msg, "wrong password") != null) return true;
    return false;
}

pub const AppState = struct {
    allocator: std.mem.Allocator,
    mutex: c_api.Mutex,
    backend_mutex: c_api.Mutex,
    backend: backend_mod.Backend,
    cfg: Config,
    proxy_ready_atomic: std.atomic.Value(bool),
    active_webhooks: std.atomic.Value(usize),

    stage: AuthStage = .idle,
    connected: bool = false,
    user_status: i32 = 0,
    tunnel_status: i32 = 0,
    last_rc: i32 = 0,
    server: []u8,
    username: []u8,
    pending_password: []u8,
    reconnect_password: []u8,
    skip_secondary: bool = false,
    was_connected: bool = false,
    manual_logout: bool = false,
    reconnect_attempts: u32 = 0,
    reconnect_halted: bool = false,
    next_reconnect_at: i64 = 0,
    last_portal_keepalive_ts: i64 = 0,
    last_tcp_keepalive_ts: i64 = 0,
    tcp_keepalive_failing: bool = false,
    pending_disconnect_alert: bool = false,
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
            allocator,
            cfg.backend,
            cfg.mock_sdk,
            cfg.core_port,
            cfg.ecagent_port,
            cfg.qax,
            cfg.openvpn,
            cfg.state_dir,
        );
        errdefer backend.deinit(allocator);

        const ver = backend.version(allocator) catch try allocator.dupe(u8, "unknown");
        errdefer allocator.free(ver);

        var st = AppState{
            .allocator = allocator,
            .mutex = c_api.Mutex.init(),
            .backend_mutex = c_api.Mutex.init(),
            .backend = backend,
            .cfg = cfg,
            .proxy_ready_atomic = std.atomic.Value(bool).init(cfg.allow_proxy_without_vpn),
            .active_webhooks = std.atomic.Value(usize).init(0),
            .server = try allocator.dupe(u8, cfg.server),
            .username = try allocator.dupe(u8, cfg.auto_username orelse ""),
            .pending_password = try allocator.dupe(u8, cfg.auto_password orelse ""),
            .reconnect_password = try allocator.dupe(u8, if (cfg.auto_reconnect) (cfg.auto_password orelse "") else ""),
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
        self.backend_mutex.lock();
        self.mutex.lock();
        self.backend.deinit(self.allocator);
        self.allocator.free(self.server);
        self.allocator.free(self.username);
        @memset(self.pending_password, 0);
        self.allocator.free(self.pending_password);
        @memset(self.reconnect_password, 0);
        self.allocator.free(self.reconnect_password);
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
        self.backend_mutex.unlock();
        self.mutex.deinit();
        self.backend_mutex.deinit();
    }

    pub fn waitWebhooks(self: *const AppState, grace_ms: u32) bool {
        var elapsed: u32 = 0;
        while (elapsed < grace_ms) {
            if (self.active_webhooks.load(.acquire) == 0) return true;
            c_api.sleepMs(20);
            elapsed += 20;
        }
        return self.active_webhooks.load(.acquire) == 0;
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

    fn copyServer(self: *AppState) ?[]u8 {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.server.len == 0) return null;
        return self.allocator.dupe(u8, self.server) catch null;
    }

    fn fetchCaptchaIfNeeded(self: *AppState, res: *const types.LoginResult) ?types.CaptchaFetchResult {
        if (res.rc == 0 or res.next_auth != .captcha) return null;
        const srv = self.copyServer() orelse return null;
        defer self.allocator.free(srv);
        return self.backend.fetchCaptcha(self.allocator, srv) catch null;
    }

    pub fn refreshStatus(self: *AppState) void {
        self.backend_mutex.lock();
        defer self.backend_mutex.unlock();

        const server_copy = self.copyServer() orelse return;
        defer self.allocator.free(server_copy);

        const snap = self.backend.queryStatus(self.allocator, server_copy) catch return;

        self.mutex.lock();
        defer self.mutex.unlock();
        self.user_status = snap.user_status;
        self.tunnel_status = snap.tunnel_status;
        self.connected = snap.connected;
        if (snap.connected) {
            self.stage = .connected;
            self.was_connected = true;
        } else if (self.stage == .connected and snap.sdk_code == 0) {
            const now = c_api.unixTimestamp();
            self.stage = .idle;
            self.setSlice(&self.last_message, "tunnel disconnected");
            self.appendLogLocked("tunnel disconnected");
            self.pending_disconnect_alert = true;
            if (self.cfg.auto_reconnect and !self.manual_logout) {
                self.next_reconnect_at = now + 10;
            }
            self.fireWebhookLocked("disconnected", "tunnel disconnected");
        }
        self.syncProxyReadyLocked();
        self.updated_at = c_api.unixTimestamp();
    }

    pub fn tick(self: *AppState) void {
        self.refreshStatus();

        const now = c_api.unixTimestamp();

        // 1. EasyConnect portal keepalive (/por/timequery.csp) every 45s.
        {
            self.backend_mutex.lock();
            defer self.backend_mutex.unlock();

            var do_keepalive = false;
            self.mutex.lock();
            if (self.connected and self.backend.kind() == .easyconnect and
                now - self.last_portal_keepalive_ts >= PORTAL_KEEPALIVE_INTERVAL_SEC)
            {
                self.last_portal_keepalive_ts = now;
                do_keepalive = true;
            }
            self.mutex.unlock();

            if (do_keepalive) {
                var ka_err_name: ?[]const u8 = null;
                const active = self.backend.keepalive(self.allocator) catch |err| blk: {
                    ka_err_name = @errorName(err);
                    break :blk true;
                };

                self.mutex.lock();
                if (ka_err_name) |ename| {
                    const msg = std.fmt.allocPrint(self.allocator, "portal keepalive warning: {s}", .{ename}) catch null;
                    if (msg) |m| {
                        defer self.allocator.free(m);
                        self.appendLogLocked(m);
                    }
                } else if (!active) {
                    self.connected = false;
                    self.user_status = 0;
                    self.tunnel_status = 0;
                    self.stage = .idle;
                    self.syncProxyReadyLocked();
                    self.setSlice(&self.last_message, "portal keepalive detected session expiry");
                    self.appendLogLocked("portal keepalive detected session expiry");
                    self.pending_disconnect_alert = true;
                    if (self.cfg.auto_reconnect and !self.manual_logout) {
                        self.next_reconnect_at = now + 10;
                    }
                    self.fireWebhookLocked("disconnected", "portal keepalive detected session expiry");
                }
                self.mutex.unlock();
            }
        }

        // 2. Generic tunnel TCP keepalive probe (performed outside mutex).
        var probe_target: ?[]u8 = null;
        {
            self.mutex.lock();
            const min_iv: i64 = @intCast(@max(self.cfg.keepalive_interval_sec, 10));
            if (self.connected) {
                if (self.cfg.keepalive_target) |t| {
                    if (t.len > 0 and now - self.last_tcp_keepalive_ts >= min_iv) {
                        self.last_tcp_keepalive_ts = now;
                        probe_target = self.allocator.dupe(u8, t) catch null;
                    }
                }
            }
            self.mutex.unlock();
        }
        if (probe_target) |target| {
            defer self.allocator.free(target);
            const probe_ok: bool = blk: {
                const hp = proxy_mod.parseHostPort(target, 80) catch break :blk false;
                const fd = c_api.connectTcp(hp.host, hp.port, 5_000) catch break :blk false;
                c_api.closeFd(fd);
                break :blk true;
            };
            self.mutex.lock();
            if (probe_ok) {
                if (self.tcp_keepalive_failing) {
                    self.tcp_keepalive_failing = false;
                    self.appendLogLocked("tunnel TCP keepalive recovered");
                }
            } else if (!self.tcp_keepalive_failing) {
                self.tcp_keepalive_failing = true;
                self.appendLogLocked("tunnel TCP keepalive failed");
            }
            self.mutex.unlock();
        }

        // 3. Controlled auto-reconnect after unexpected disconnect.
        {
            self.backend_mutex.lock();
            defer self.backend_mutex.unlock();

            var srv_copy: ?[]u8 = null;
            var user_copy: ?[]u8 = null;
            var pass_copy: ?[]u8 = null;
            var skip_sec = false;
            var attempt_num: u32 = 0;

            defer {
                if (srv_copy) |s| self.allocator.free(s);
                if (user_copy) |u| self.allocator.free(u);
                if (pass_copy) |p| {
                    @memset(p, 0);
                    self.allocator.free(p);
                }
            }

            {
                self.mutex.lock();
                defer self.mutex.unlock();

                if (!self.cfg.auto_reconnect or self.manual_logout or !self.was_connected or
                    self.connected or self.reconnect_halted or self.stage != .idle or
                    now < self.next_reconnect_at or self.server.len == 0 or
                    self.username.len == 0 or self.reconnect_password.len == 0)
                {
                    return;
                }

                self.reconnect_attempts += 1;
                if (self.reconnect_attempts > MAX_RECONNECT_ATTEMPTS) {
                    self.reconnect_halted = true;
                    self.setSlice(&self.last_message, "auto-reconnect halted: max attempts reached");
                    self.appendLogLocked("auto-reconnect halted: max attempts reached");
                    self.fireWebhookLocked("reconnect_failed", "max attempts reached");
                    return;
                }

                attempt_num = self.reconnect_attempts;
                srv_copy = self.allocator.dupe(u8, self.server) catch return;
                user_copy = self.allocator.dupe(u8, self.username) catch return;
                pass_copy = self.allocator.dupe(u8, self.reconnect_password) catch return;
                skip_sec = self.skip_secondary;

                const attempt_msg = std.fmt.allocPrint(
                    self.allocator,
                    "auto-reconnect attempt {d}/{d}",
                    .{ attempt_num, MAX_RECONNECT_ATTEMPTS },
                ) catch null;
                if (attempt_msg) |m| {
                    defer self.allocator.free(m);
                    self.appendLogLocked(m);
                }
            }

            var res = self.backend.loginByPwd(
                self.allocator,
                srv_copy.?,
                user_copy.?,
                pass_copy.?,
                skip_sec,
            ) catch |err| {
                self.mutex.lock();
                defer self.mutex.unlock();
                self.next_reconnect_at = now + reconnectBackoffSec(attempt_num);
                const err_msg = std.fmt.allocPrint(self.allocator, "auto-reconnect error: {s}", .{@errorName(err)}) catch null;
                if (err_msg) |m| {
                    defer self.allocator.free(m);
                    self.appendLogLocked(m);
                }
                return;
            };
            defer res.deinit(self.allocator);

            var cap_opt = self.fetchCaptchaIfNeeded(&res);
            defer if (cap_opt) |*c_res| c_res.deinit(self.allocator);

            self.mutex.lock();
            defer self.mutex.unlock();

            self.applyLoginResultLocked(&res, true, if (cap_opt) |*c_res| c_res else null);

            if (self.stage.needsInteraction()) {
                self.reconnect_halted = true;
                self.appendLogLocked("auto-reconnect paused: interactive verification required");
                self.fireWebhookLocked("need_verification", self.last_message);
            } else if (!self.connected) {
                if (isFatalAuthError(self.last_rc, self.last_message)) {
                    self.reconnect_halted = true;
                    self.appendLogLocked("auto-reconnect halted: fatal auth/lockout error");
                    self.fireWebhookLocked("reconnect_failed", self.last_message);
                } else {
                    self.stage = .idle;
                    self.next_reconnect_at = now + reconnectBackoffSec(self.reconnect_attempts);
                }
            }
        }
    }

    pub fn login(
        self: *AppState,
        server_in: ?[]const u8,
        username: []const u8,
        password: []const u8,
        skip_secondary: bool,
    ) !void {
        self.backend_mutex.lock();
        defer self.backend_mutex.unlock();

        var srv_copy: ?[]u8 = null;
        var user_copy: ?[]u8 = null;
        var pass_copy: ?[]u8 = null;
        defer {
            if (srv_copy) |s| self.allocator.free(s);
            if (user_copy) |u| self.allocator.free(u);
            if (pass_copy) |p| {
                @memset(p, 0);
                self.allocator.free(p);
            }
        }

        {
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
            if (password.len > 0) {
                self.setSlice(&self.pending_password, password);
                if (self.cfg.auto_reconnect) {
                    @memset(self.reconnect_password, 0);
                    self.setSlice(&self.reconnect_password, password);
                }
            } else if (self.pending_password.len == 0) {
                if (self.reconnect_password.len > 0) {
                    self.setSlice(&self.pending_password, self.reconnect_password);
                } else if (self.cfg.auto_password) |ap| {
                    if (ap.len > 0) {
                        self.setSlice(&self.pending_password, ap);
                        if (self.cfg.auto_reconnect) {
                            @memset(self.reconnect_password, 0);
                            self.setSlice(&self.reconnect_password, ap);
                        }
                    }
                }
            }
            if (self.pending_password.len == 0) {
                self.stage = .err;
                self.last_rc = -2;
                self.setSlice(&self.last_message, "password is required");
                self.appendLogLocked("login failed: missing password");
                return;
            }
            self.manual_logout = false;
            self.reconnect_halted = false;
            self.reconnect_attempts = 0;
            self.next_reconnect_at = 0;
            self.skip_secondary = skip_secondary;
            self.connected = false;
            self.syncProxyReadyLocked();
            self.stage = .connecting;
            self.setSlice(&self.last_message, "authenticating with password...");
            self.appendLogLocked("starting password login");

            srv_copy = try self.allocator.dupe(u8, self.server);
            user_copy = try self.allocator.dupe(u8, self.username);
            pass_copy = try self.allocator.dupe(u8, self.pending_password);
        }

        var res = self.backend.loginByPwd(
            self.allocator,
            srv_copy.?,
            user_copy.?,
            pass_copy.?,
            skip_secondary,
        ) catch |err| {
            const msg = std.fmt.allocPrint(self.allocator, "login failed: {s}", .{@errorName(err)}) catch null;
            self.mutex.lock();
            self.connected = false;
            self.last_rc = -1;
            self.stage = .err;
            self.syncProxyReadyLocked();
            if (msg) |m| {
                defer self.allocator.free(m);
                self.setSlice(&self.last_message, m);
                self.appendLogLocked(m);
            } else {
                self.setSlice(&self.last_message, "login failed");
                self.appendLogLocked("login failed");
            }
            self.mutex.unlock();
            return err;
        };
        defer res.deinit(self.allocator);

        var cap_opt = self.fetchCaptchaIfNeeded(&res);
        defer if (cap_opt) |*c_res| c_res.deinit(self.allocator);

        self.mutex.lock();
        defer self.mutex.unlock();
        self.applyLoginResultLocked(&res, true, if (cap_opt) |*c_res| c_res else null);
    }

    pub fn sendSms(self: *AppState) !void {
        self.backend_mutex.lock();
        defer self.backend_mutex.unlock();

        var res = try self.backend.fetchSms(self.allocator);
        defer res.deinit(self.allocator);

        self.mutex.lock();
        defer self.mutex.unlock();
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
        self.backend_mutex.lock();
        defer self.backend_mutex.unlock();

        var res = try self.backend.loginBySms(self.allocator, code);
        defer res.deinit(self.allocator);

        var cap_opt = self.fetchCaptchaIfNeeded(&res);
        defer if (cap_opt) |*c_res| c_res.deinit(self.allocator);

        self.mutex.lock();
        defer self.mutex.unlock();
        self.applyLoginResultLocked(&res, false, if (cap_opt) |*c_res| c_res else null);
    }

    pub fn submitTotp(self: *AppState, token: []const u8) !void {
        self.backend_mutex.lock();
        defer self.backend_mutex.unlock();

        var res = try self.backend.loginByTotp(self.allocator, token);
        defer res.deinit(self.allocator);

        var cap_opt = self.fetchCaptchaIfNeeded(&res);
        defer if (cap_opt) |*c_res| c_res.deinit(self.allocator);

        self.mutex.lock();
        defer self.mutex.unlock();
        self.applyLoginResultLocked(&res, false, if (cap_opt) |*c_res| c_res else null);
    }

    pub fn submitRadius(self: *AppState, token: []const u8) !void {
        self.backend_mutex.lock();
        defer self.backend_mutex.unlock();

        var res = try self.backend.loginByRadius(self.allocator, token);
        defer res.deinit(self.allocator);

        var cap_opt = self.fetchCaptchaIfNeeded(&res);
        defer if (cap_opt) |*c_res| c_res.deinit(self.allocator);

        self.mutex.lock();
        defer self.mutex.unlock();
        self.applyLoginResultLocked(&res, false, if (cap_opt) |*c_res| c_res else null);
    }

    pub fn fetchCaptcha(self: *AppState) !void {
        self.backend_mutex.lock();
        defer self.backend_mutex.unlock();

        const server_copy = blk: {
            self.mutex.lock();
            defer self.mutex.unlock();
            break :blk try self.allocator.dupe(u8, self.server);
        };
        defer self.allocator.free(server_copy);

        var cap = try self.backend.fetchCaptcha(self.allocator, server_copy);
        defer cap.deinit(self.allocator);

        self.mutex.lock();
        defer self.mutex.unlock();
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
        self.backend_mutex.lock();
        defer self.backend_mutex.unlock();

        var chk = try self.backend.checkCaptcha(self.allocator, code);
        defer chk.deinit(self.allocator);

        if (chk.rc != 0) {
            const srv_copy = self.copyServer();
            defer if (srv_copy) |s| self.allocator.free(s);

            var cap_opt: ?types.CaptchaFetchResult = if (srv_copy) |s|
                self.backend.fetchCaptcha(self.allocator, s) catch null
            else
                null;
            defer if (cap_opt) |*c_res| c_res.deinit(self.allocator);

            self.mutex.lock();
            defer self.mutex.unlock();
            self.last_rc = chk.rc;
            self.stage = .need_captcha;
            self.setSlice(&self.last_message, chk.error_message orelse "captcha check failed");
            self.appendLogLocked("graphic captcha verification failed");
            if (cap_opt) |*c_res| {
                if (c_res.rc == 0) {
                    self.setSlice(&self.captcha_mime, c_res.mime);
                    self.setSlice(&self.captcha_b64, c_res.image_data);
                    self.setSlice(&self.captcha_id, c_res.captcha_id orelse "");
                }
            }
            return;
        }

        var srv_copy: ?[]u8 = null;
        var user_copy: ?[]u8 = null;
        var pass_copy: ?[]u8 = null;
        var skip_sec = false;
        defer {
            if (srv_copy) |s| self.allocator.free(s);
            if (user_copy) |u| self.allocator.free(u);
            if (pass_copy) |p| {
                @memset(p, 0);
                self.allocator.free(p);
            }
        }

        {
            self.mutex.lock();
            defer self.mutex.unlock();
            self.last_rc = chk.rc;
            self.setSlice(&self.captcha_b64, "");
            self.setSlice(&self.captcha_mime, "");
            self.setSlice(&self.captcha_id, "");
            self.appendLogLocked("graphic captcha verified");

            const effective_pwd: []const u8 = if (self.pending_password.len > 0)
                self.pending_password
            else if (self.reconnect_password.len > 0)
                self.reconnect_password
            else
                self.cfg.auto_password orelse "";

            if (self.username.len > 0 and effective_pwd.len > 0 and self.server.len > 0) {
                if (self.pending_password.len == 0) {
                    self.setSlice(&self.pending_password, effective_pwd);
                }
                srv_copy = try self.allocator.dupe(u8, self.server);
                user_copy = try self.allocator.dupe(u8, self.username);
                pass_copy = try self.allocator.dupe(u8, effective_pwd);
                skip_sec = self.skip_secondary;
            } else {
                self.stage = .idle;
                self.setSlice(&self.last_message, "captcha verified; submit username & password");
                return;
            }
        }

        var res = try self.backend.loginByPwd(
            self.allocator,
            srv_copy.?,
            user_copy.?,
            pass_copy.?,
            skip_sec,
        );
        defer res.deinit(self.allocator);

        var cap_opt = self.fetchCaptchaIfNeeded(&res);
        defer if (cap_opt) |*c_res| c_res.deinit(self.allocator);

        self.mutex.lock();
        defer self.mutex.unlock();
        self.applyLoginResultLocked(&res, true, if (cap_opt) |*c_res| c_res else null);
    }

    pub fn logout(self: *AppState) void {
        self.backend_mutex.lock();
        defer self.backend_mutex.unlock();

        const rc = self.backend.logout(self.allocator);

        self.mutex.lock();
        defer self.mutex.unlock();
        self.last_rc = rc;
        self.connected = false;
        self.syncProxyReadyLocked();
        self.user_status = 0;
        self.tunnel_status = 0;
        self.stage = .idle;
        self.manual_logout = true;
        self.was_connected = false;
        self.reconnect_attempts = 0;
        self.reconnect_halted = false;
        self.next_reconnect_at = 0;
        self.pending_disconnect_alert = false;
        self.tcp_keepalive_failing = false;
        @memset(self.pending_password, 0);
        self.setSlice(&self.pending_password, "");
        @memset(self.reconnect_password, 0);
        self.setSlice(&self.reconnect_password, "");
        self.setSlice(&self.phone_hint, "");
        self.setSlice(&self.captcha_b64, "");
        self.setSlice(&self.captcha_mime, "");
        self.setSlice(&self.captcha_id, "");
        self.setSlice(&self.last_message, "logged out");
        self.appendLogLocked("logged out");
    }

    fn applyLoginResultLocked(
        self: *AppState,
        res: *const types.LoginResult,
        from_pwd: bool,
        prefetched_captcha: ?*const types.CaptchaFetchResult,
    ) void {
        self.last_rc = res.rc;
        if (res.phone_hint) |p| self.setSlice(&self.phone_hint, p);

        if (res.rc == 0) {
            switch (res.next_auth) {
                .ok => {
                    const now = c_api.unixTimestamp();
                    self.connected = true;
                    self.syncProxyReadyLocked();
                    self.user_status = 2;
                    self.tunnel_status = 2;
                    self.stage = .connected;
                    self.was_connected = true;
                    self.manual_logout = false;
                    self.reconnect_attempts = 0;
                    self.reconnect_halted = false;
                    self.next_reconnect_at = 0;
                    self.last_portal_keepalive_ts = now;
                    self.last_tcp_keepalive_ts = now;
                    self.tcp_keepalive_failing = false;
                    @memset(self.pending_password, 0);
                    self.setSlice(&self.pending_password, "");
                    self.setSlice(&self.last_message, "connected and tunnel is ready");
                    self.appendLogLocked("login succeeded; tunnel connected");
                    if (self.pending_disconnect_alert) {
                        self.pending_disconnect_alert = false;
                        self.fireWebhookLocked("reconnected", "tunnel reconnected");
                    }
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
            if (prefetched_captcha) |c_res| {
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
        try out.appendSlice(allocator, ",\"auto_reconnect\":");
        try out.appendSlice(allocator, if (self.cfg.auto_reconnect) "true" else "false");
        try out.appendSlice(allocator, ",\"reconnect_halted\":");
        try out.appendSlice(allocator, if (self.reconnect_halted) "true" else "false");
        try appendJsonInt(&out, allocator, ",\"reconnect_attempts\"", self.reconnect_attempts);
        try out.appendSlice(allocator, ",");
        try appendJsonKv(&out, allocator, "keepalive_target", self.cfg.keepalive_target orelse "", true);
        try appendJsonInt(&out, allocator, ",\"keepalive_interval_sec\"", self.cfg.keepalive_interval_sec);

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

    fn fireWebhookLocked(self: *AppState, event: []const u8, detail: []const u8) void {
        const raw_url = self.cfg.notify_webhook orelse return;
        if (raw_url.len == 0) return;

        while (true) {
            const cur = self.active_webhooks.load(.acquire);
            if (cur >= MAX_WEBHOOK_WORKERS) return;
            if (self.active_webhooks.cmpxchgWeak(cur, cur + 1, .acq_rel, .acquire) == null) break;
        }
        errdefer _ = self.active_webhooks.fetchSub(1, .acq_rel);

        const url_copy = self.allocator.dupe(u8, raw_url) catch return;
        errdefer self.allocator.free(url_copy);

        const payload = self.buildWebhookPayloadLocked(event, detail) catch return;
        errdefer self.allocator.free(payload);

        const t = std.Thread.spawn(.{}, sendWebhookWorker, .{ self.allocator, &self.active_webhooks, url_copy, payload }) catch return;
        t.detach();
    }

    fn buildWebhookPayloadLocked(self: *const AppState, event: []const u8, detail: []const u8) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.allocator);

        const summary = try std.fmt.allocPrint(
            self.allocator,
            "[atrust-cli] {s} ({s}) stage={s}: {s}",
            .{ event, self.backend.kindName(), self.stage.name(), detail },
        );
        defer self.allocator.free(summary);

        try out.appendSlice(self.allocator, "{");
        try appendJsonKv(&out, self.allocator, "event", event, true);
        try out.appendSlice(self.allocator, ",");
        try appendJsonKv(&out, self.allocator, "backend", self.backend.kindName(), true);
        try out.appendSlice(self.allocator, ",");
        try appendJsonKv(&out, self.allocator, "server", self.server, true);
        try out.appendSlice(self.allocator, ",");
        try appendJsonKv(&out, self.allocator, "stage", self.stage.name(), true);
        try out.appendSlice(self.allocator, ",\"connected\":");
        try out.appendSlice(self.allocator, if (self.connected) "true" else "false");
        try out.appendSlice(self.allocator, ",");
        try appendJsonKv(&out, self.allocator, "message", detail, true);
        try out.appendSlice(self.allocator, ",");
        try appendJsonKv(&out, self.allocator, "text", summary, true);
        try appendJsonInt(&out, self.allocator, ",\"timestamp\"", c_api.unixTimestamp());
        try out.appendSlice(self.allocator, "}");
        return try out.toOwnedSlice(self.allocator);
    }
};

fn sendWebhookWorker(
    allocator: std.mem.Allocator,
    active_webhooks: *std.atomic.Value(usize),
    url: []u8,
    payload: []u8,
) void {
    defer _ = active_webhooks.fetchSub(1, .acq_rel);
    defer allocator.free(url);
    defer allocator.free(payload);

    var tls_opt: ?tls_http.TlsLib = null;
    defer if (tls_opt) |*t| t.deinit();

    if (std.mem.startsWith(u8, url, "https://")) {
        tls_opt = tls_http.TlsLib.open() catch return;
    }
    const tls_ptr: ?*tls_http.TlsLib = if (tls_opt) |*t| t else null;

    var resp = tls_http.request(allocator, tls_ptr, .{
        .method = "POST",
        .url = url,
        .body = payload,
        .content_type = "application/json",
        .timeout_ms = 5_000,
    }) catch return;
    resp.deinit(allocator);
}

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

test "auto-reconnect succeeds after unexpected disconnect and stops after manual logout" {
    const alloc = std.testing.allocator;
    var st = try AppState.init(alloc, .{
        .backend = .easyconnect,
        .server = "https://vpn.example.com",
        .mock_sdk = true,
        .auto_reconnect = true,
    });
    defer st.deinit();

    try st.login(null, "alice", "pw123", false);
    try std.testing.expectEqual(AuthStage.connected, st.stage);
    try std.testing.expectEqualStrings("pw123", st.reconnect_password);

    // Simulate unexpected tunnel drop in backend.
    st.backend.easyconnect.mock.connected = false;
    st.tick();
    try std.testing.expectEqual(AuthStage.idle, st.stage);
    try std.testing.expect(!st.connected);
    try std.testing.expect(!st.reconnect_halted);

    // Force due timestamp and run tick -> should auto-reconnect.
    st.next_reconnect_at = c_api.unixTimestamp() - 1;
    st.tick();
    try std.testing.expectEqual(AuthStage.connected, st.stage);
    try std.testing.expect(st.connected);
    try std.testing.expectEqual(@as(u32, 0), st.reconnect_attempts);

    // Manual logout wipes reconnect password and disables reconnect.
    st.logout();
    try std.testing.expect(st.manual_logout);
    try std.testing.expectEqual(@as(usize, 0), st.reconnect_password.len);
    st.next_reconnect_at = c_api.unixTimestamp() - 1;
    st.tick();
    try std.testing.expectEqual(AuthStage.idle, st.stage);
    try std.testing.expect(!st.connected);
}

test "auto-reconnect halts immediately when secondary auth is required" {
    const alloc = std.testing.allocator;
    var st = try AppState.init(alloc, .{
        .backend = .easyconnect,
        .server = "https://vpn.example.com",
        .mock_sdk = true,
        .auto_reconnect = true,
    });
    defer st.deinit();

    // First connect directly, then switch username to one requiring SMS on next login.
    try st.login(null, "alice", "pw123", false);
    try std.testing.expectEqual(AuthStage.connected, st.stage);

    st.setSlice(&st.username, "alice-sms");
    st.backend.easyconnect.mock.connected = false;
    st.tick();
    try std.testing.expectEqual(AuthStage.idle, st.stage);

    st.next_reconnect_at = c_api.unixTimestamp() - 1;
    st.tick();
    try std.testing.expectEqual(AuthStage.need_sms, st.stage);
    try std.testing.expect(st.reconnect_halted);
    try std.testing.expectEqual(@as(u32, 1), st.reconnect_attempts);

    // Subsequent ticks must not retry while halted.
    st.tick();
    try std.testing.expectEqual(AuthStage.need_sms, st.stage);
    try std.testing.expectEqual(@as(u32, 1), st.reconnect_attempts);
}

test "failed captcha check stays in need_captcha and refreshes captcha" {
    const alloc = std.testing.allocator;
    var st = try AppState.init(alloc, .{
        .backend = .atrust,
        .server = "https://vpn.example.com",
        .mock_sdk = true,
    });
    defer st.deinit();

    try st.login(null, "bob-captcha", "pw123", false);
    try std.testing.expectEqual(AuthStage.need_captcha, st.stage);
    const first_id = try alloc.dupe(u8, st.captcha_id);
    defer alloc.free(first_id);
    try std.testing.expect(first_id.len > 0);

    try st.submitCaptcha("0000");
    try std.testing.expectEqual(AuthStage.need_captcha, st.stage);
    try std.testing.expect(st.last_rc != 0);
    try std.testing.expect(std.mem.indexOf(u8, st.last_message, "invalid graphic captcha") != null);
    try std.testing.expect(st.captcha_id.len > 0);
    try std.testing.expect(!std.mem.eql(u8, first_id, st.captcha_id));
}

test "toJson does not block when backend_mutex is held" {
    const alloc = std.testing.allocator;
    var st = try AppState.init(alloc, .{
        .backend = .atrust,
        .server = "https://vpn.example.com",
        .mock_sdk = true,
    });
    defer st.deinit();

    st.backend_mutex.lock();
    defer st.backend_mutex.unlock();

    const json = try st.toJson(alloc);
    defer alloc.free(json);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"stage\":\"idle\"") != null);
}

test "re-login with empty password falls back to configured password and errors when absent" {
    const alloc = std.testing.allocator;
    var st = try AppState.init(alloc, .{
        .backend = .atrust,
        .server = "https://vpn.example.com",
        .auto_username = "alice",
        .auto_password = "pw123",
        .auto_reconnect = true,
        .mock_sdk = true,
    });
    defer st.deinit();

    // Connect once; pending_password is cleared on success.
    try st.login(null, "alice", "pw123", false);
    try std.testing.expectEqual(AuthStage.connected, st.stage);
    try std.testing.expectEqual(@as(usize, 0), st.pending_password.len);

    // Re-login with empty password succeeds via reconnect_password / auto_password fallback.
    st.backend.atrust.mock.connected = false;
    try st.login(null, "", "", false);
    try std.testing.expectEqual(AuthStage.connected, st.stage);

    // Manual logout wipes reconnect_password, but auto_password still satisfies explicit login.
    st.logout();
    try std.testing.expectEqual(@as(usize, 0), st.reconnect_password.len);
    try st.login(null, "", "", false);
    try std.testing.expectEqual(AuthStage.connected, st.stage);

    // Without any configured/saved password, empty password fails cleanly without hitting backend.
    var st_no_pwd = try AppState.init(alloc, .{
        .backend = .atrust,
        .server = "https://vpn.example.com",
        .mock_sdk = true,
    });
    defer st_no_pwd.deinit();
    try st_no_pwd.login(null, "alice", "", false);
    try std.testing.expectEqual(AuthStage.err, st_no_pwd.stage);
    try std.testing.expectEqualStrings("password is required", st_no_pwd.last_message);
}

test "submitCaptcha completes login using reconnect_password when pending_password was cleared" {
    const alloc = std.testing.allocator;
    var st = try AppState.init(alloc, .{
        .backend = .atrust,
        .server = "https://vpn.example.com",
        .auto_username = "bob-captcha",
        .auto_password = "pw123",
        .auto_reconnect = true,
        .mock_sdk = true,
    });
    defer st.deinit();

    try st.login(null, "bob-captcha", "pw123", false);
    try std.testing.expectEqual(AuthStage.need_captcha, st.stage);

    // Simulate cleared pending_password (e.g., UI re-login path) while reconnect_password remains.
    @memset(st.pending_password, 0);
    st.setSlice(&st.pending_password, "");

    try st.submitCaptcha("4829");
    try std.testing.expectEqual(AuthStage.need_sms, st.stage);
}
