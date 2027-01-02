const std = @import("std");
const c_api = @import("c_api.zig");
const state_mod = @import("state.zig");

const WEB_UI_HTML = @embedFile("web_ui.html");
pub const MAX_WEB_CLIENTS: usize = 64;
const DEFAULT_HTTP_TIMEOUT_MS: i32 = 15_000;
const LOGIN_HTTP_TIMEOUT_MS: i32 = 90_000;

pub const WebServer = struct {
    allocator: std.mem.Allocator,
    state: *state_mod.AppState,
    listen_fd: c_int,
    accept_thread: ?std.Thread = null,
    stopping: std.atomic.Value(bool),
    active_clients: std.atomic.Value(usize),

    pub fn start(
        allocator: std.mem.Allocator,
        state: *state_mod.AppState,
        host: []const u8,
        port: u16,
    ) !*WebServer {
        const fd = try c_api.listenTcp(host, port);
        errdefer c_api.closeFd(fd);

        const srv = try allocator.create(WebServer);
        errdefer allocator.destroy(srv);
        srv.* = .{
            .allocator = allocator,
            .state = state,
            .listen_fd = fd,
            .stopping = std.atomic.Value(bool).init(false),
            .active_clients = std.atomic.Value(usize).init(0),
        };

        srv.accept_thread = try std.Thread.spawn(.{}, acceptLoop, .{srv});
        return srv;
    }

    pub fn stop(self: *WebServer, grace_ms: u32) bool {
        self.stopping.store(true, .release);
        c_api.shutdownFd(self.listen_fd);
        if (self.accept_thread) |t| {
            t.join();
            self.accept_thread = null;
        }
        c_api.closeFd(self.listen_fd);
        self.listen_fd = -1;

        var elapsed: u32 = 0;
        while (elapsed < grace_ms) {
            if (self.active_clients.load(.acquire) == 0) return true;
            c_api.sleepMs(20);
            elapsed += 20;
        }
        return self.active_clients.load(.acquire) == 0;
    }
};

fn acquireWebSlot(srv: *WebServer) bool {
    while (true) {
        const cur = srv.active_clients.load(.acquire);
        if (cur >= MAX_WEB_CLIENTS) return false;
        if (srv.active_clients.cmpxchgWeak(cur, cur + 1, .acq_rel, .acquire) == null) return true;
    }
}

fn acceptLoop(srv: *WebServer) void {
    while (!srv.stopping.load(.acquire)) {
        const client_fd = switch (c_api.acceptClientWithTimeout(srv.listen_fd, 500)) {
            .client => |fd| fd,
            .timeout => continue,
            .closed => break,
        };
        if (srv.stopping.load(.acquire) or !acquireWebSlot(srv)) {
            c_api.writeAll(client_fd, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") catch {};
            c_api.closeFd(client_fd);
            continue;
        }
        const t = std.Thread.spawn(.{}, handleClient, .{ srv, client_fd }) catch {
            _ = srv.active_clients.fetchSub(1, .acq_rel);
            c_api.closeFd(client_fd);
            continue;
        };
        t.detach();
    }
}

fn handleClient(srv: *WebServer, fd: c_int) void {
    defer _ = srv.active_clients.fetchSub(1, .acq_rel);
    defer c_api.closeFd(fd);
    c_api.setSocketTimeouts(fd, DEFAULT_HTTP_TIMEOUT_MS);

    var req_buf: std.ArrayList(u8) = .empty;
    defer req_buf.deinit(srv.allocator);

    var tmp: [4096]u8 = undefined;
    var header_end: ?usize = null;
    var content_length: usize = 0;

    while (req_buf.items.len < 256 * 1024) {
        const n = c_api.readSome(fd, &tmp) catch return;
        if (n == 0) break;
        req_buf.appendSlice(srv.allocator, tmp[0..n]) catch return;

        if (header_end == null) {
            if (std.mem.indexOf(u8, req_buf.items, "\r\n\r\n")) |idx| {
                header_end = idx + 4;
                content_length = parseContentLength(req_buf.items[0..header_end.?]);
                if (content_length > 256 * 1024) {
                    sendHttp(srv.allocator, fd, 413, "application/json", "{\"error\":\"payload too large\"}");
                    return;
                }
            }
        }
        if (header_end) |he| {
            if (req_buf.items.len >= he + content_length) break;
        }
    }

    const he = header_end orelse return;
    const head = req_buf.items[0..he];
    const body = if (req_buf.items.len >= he + content_length)
        req_buf.items[he .. he + content_length]
    else
        req_buf.items[he..];

    const line_end = std.mem.indexOf(u8, head, "\r\n") orelse return;
    const req_line = head[0..line_end];
    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method = parts.next() orelse return;
    const raw_target = parts.next() orelse return;
    const q_idx = std.mem.indexOfScalar(u8, raw_target, '?');
    const path = if (q_idx) |q| raw_target[0..q] else raw_target;
    const query = if (q_idx) |q| raw_target[q + 1 ..] else "";

    if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, path, "/")) {
        sendHttp(srv.allocator, fd, 200, "text/html; charset=utf-8", WEB_UI_HTML);
        return;
    }
    if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, path, "/healthz")) {
        sendHttp(srv.allocator, fd, 200, "application/json", "{\"ok\":true}");
        return;
    }

    if (srv.state.cfg.web_token) |expected_tok| {
        if (!isAuthorized(head[line_end + 2 ..], expected_tok)) {
            sendHttp(srv.allocator, fd, 401, "application/json", "{\"error\":\"unauthorized\"}");
            return;
        }
    }

    if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, path, "/api/login")) {
        c_api.setSocketTimeouts(fd, LOGIN_HTTP_TIMEOUT_MS);
    }
    routeApi(srv, fd, method, path, query, body);
}

fn routeApi(srv: *WebServer, fd: c_int, method: []const u8, path: []const u8, query: []const u8, body: []const u8) void {
    const alloc = srv.allocator;

    if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, path, "/api/status")) {
        if (std.mem.indexOf(u8, query, "refresh=1") != null) {
            srv.state.refreshStatus();
        }
        const json = srv.state.toJson(alloc) catch {
            sendHttp(alloc, fd, 500, "application/json", "{\"error\":\"oom\"}");
            return;
        };
        defer alloc.free(json);
        sendHttp(alloc, fd, 200, "application/json", json);
        return;
    }

    if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, path, "/api/login")) {
        const LoginPayload = struct {
            server: ?[]const u8 = null,
            username: []const u8 = "",
            password: []const u8 = "",
            skip_secondary: bool = false,
        };
        const parsed = std.json.parseFromSlice(LoginPayload, alloc, body, .{ .ignore_unknown_fields = true }) catch {
            sendHttp(alloc, fd, 400, "application/json", "{\"error\":\"invalid JSON\"}");
            return;
        };
        defer parsed.deinit();

        srv.state.login(
            parsed.value.server,
            parsed.value.username,
            parsed.value.password,
            parsed.value.skip_secondary,
        ) catch {
            sendHttp(alloc, fd, 500, "application/json", "{\"error\":\"login failed\"}");
            return;
        };
        const json = srv.state.toJson(alloc) catch return;
        defer alloc.free(json);
        sendHttp(alloc, fd, 200, "application/json", json);
        return;
    }

    if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, path, "/api/logout")) {
        srv.state.logout();
        const json = srv.state.toJson(alloc) catch return;
        defer alloc.free(json);
        sendHttp(alloc, fd, 200, "application/json", json);
        return;
    }

    if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, path, "/api/sms/send")) {
        srv.state.sendSms() catch {
            sendHttp(alloc, fd, 500, "application/json", "{\"error\":\"send sms failed\"}");
            return;
        };
        const json = srv.state.toJson(alloc) catch return;
        defer alloc.free(json);
        sendHttp(alloc, fd, 200, "application/json", json);
        return;
    }

    if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, path, "/api/sms/verify")) {
        const CodePayload = struct { code: []const u8 = "" };
        const parsed = std.json.parseFromSlice(CodePayload, alloc, body, .{ .ignore_unknown_fields = true }) catch {
            sendHttp(alloc, fd, 400, "application/json", "{\"error\":\"invalid JSON\"}");
            return;
        };
        defer parsed.deinit();

        srv.state.submitSms(parsed.value.code) catch {
            sendHttp(alloc, fd, 500, "application/json", "{\"error\":\"sms verify failed\"}");
            return;
        };
        const json = srv.state.toJson(alloc) catch return;
        defer alloc.free(json);
        sendHttp(alloc, fd, 200, "application/json", json);
        return;
    }

    if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, path, "/api/totp/verify")) {
        const TotpPayload = struct { token: []const u8 = "" };
        const parsed = std.json.parseFromSlice(TotpPayload, alloc, body, .{ .ignore_unknown_fields = true }) catch {
            sendHttp(alloc, fd, 400, "application/json", "{\"error\":\"invalid JSON\"}");
            return;
        };
        defer parsed.deinit();

        srv.state.submitTotp(parsed.value.token) catch {
            sendHttp(alloc, fd, 500, "application/json", "{\"error\":\"totp verify failed\"}");
            return;
        };
        const json = srv.state.toJson(alloc) catch return;
        defer alloc.free(json);
        sendHttp(alloc, fd, 200, "application/json", json);
        return;
    }

    if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, path, "/api/radius/verify")) {
        const RadiusPayload = struct { token: []const u8 = "" };
        const parsed = std.json.parseFromSlice(RadiusPayload, alloc, body, .{ .ignore_unknown_fields = true }) catch {
            sendHttp(alloc, fd, 400, "application/json", "{\"error\":\"invalid JSON\"}");
            return;
        };
        defer parsed.deinit();

        srv.state.submitRadius(parsed.value.token) catch {
            sendHttp(alloc, fd, 500, "application/json", "{\"error\":\"radius verify failed\"}");
            return;
        };
        const json = srv.state.toJson(alloc) catch return;
        defer alloc.free(json);
        sendHttp(alloc, fd, 200, "application/json", json);
        return;
    }

    if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, path, "/api/captcha/fetch")) {
        srv.state.fetchCaptcha() catch {
            sendHttp(alloc, fd, 500, "application/json", "{\"error\":\"captcha fetch failed\"}");
            return;
        };
        const json = srv.state.toJson(alloc) catch return;
        defer alloc.free(json);
        sendHttp(alloc, fd, 200, "application/json", json);
        return;
    }

    if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, path, "/api/captcha/verify")) {
        const CapPayload = struct { code: []const u8 = "" };
        const parsed = std.json.parseFromSlice(CapPayload, alloc, body, .{ .ignore_unknown_fields = true }) catch {
            sendHttp(alloc, fd, 400, "application/json", "{\"error\":\"invalid JSON\"}");
            return;
        };
        defer parsed.deinit();

        srv.state.submitCaptcha(parsed.value.code) catch {
            sendHttp(alloc, fd, 500, "application/json", "{\"error\":\"captcha verify failed\"}");
            return;
        };
        const json = srv.state.toJson(alloc) catch return;
        defer alloc.free(json);
        sendHttp(alloc, fd, 200, "application/json", json);
        return;
    }

    sendHttp(alloc, fd, 404, "application/json", "{\"error\":\"not found\"}");
}

fn parseContentLength(headers: []const u8) usize {
    var lines = std.mem.splitSequence(u8, headers, "\r\n");
    while (lines.next()) |line| {
        const prefix = "content-length:";
        if (line.len >= prefix.len and std.ascii.eqlIgnoreCase(line[0..prefix.len], prefix)) {
            const val = std.mem.trim(u8, line[prefix.len..], " \t");
            return std.fmt.parseInt(usize, val, 10) catch 0;
        }
    }
    return 0;
}

fn isAuthorized(headers: []const u8, expected: []const u8) bool {
    var lines = std.mem.splitSequence(u8, headers, "\r\n");
    while (lines.next()) |line| {
        if (std.ascii.startsWithIgnoreCase(line, "x-auth-token:")) {
            const val = std.mem.trim(u8, line["x-auth-token:".len..], " \t");
            if (std.mem.eql(u8, val, expected)) return true;
        } else if (std.ascii.startsWithIgnoreCase(line, "authorization:")) {
            const val = std.mem.trim(u8, line["authorization:".len..], " \t");
            if (std.ascii.startsWithIgnoreCase(val, "bearer ")) {
                const tok = std.mem.trim(u8, val["bearer ".len..], " \t");
                if (std.mem.eql(u8, tok, expected)) return true;
            }
        }
    }
    return false;
}

fn sendHttp(
    allocator: std.mem.Allocator,
    fd: c_int,
    status: u16,
    content_type: []const u8,
    body: []const u8,
) void {
    const reason = switch (status) {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        413 => "Payload Too Large",
        else => "Internal Server Error",
    };
    const head = std.fmt.allocPrint(
        allocator,
        "HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        .{ status, reason, content_type, body.len },
    ) catch return;
    defer allocator.free(head);
    c_api.writeAll(fd, head) catch return;
    if (body.len > 0) {
        c_api.writeAll(fd, body) catch {};
    }
}

test "WebServer start and graceful stop join cleanly" {
    const alloc = std.testing.allocator;
    var st = try state_mod.AppState.init(alloc, .{
        .backend = .atrust,
        .server = "https://vpn.example.com",
        .mock_sdk = true,
    });
    defer st.deinit();

    const srv = try WebServer.start(alloc, &st, "127.0.0.1", 0);
    try std.testing.expect(srv.stop(1000));
    alloc.destroy(srv);
}
