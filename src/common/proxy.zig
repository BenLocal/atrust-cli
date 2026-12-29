const std = @import("std");
const c_api = @import("c_api.zig");
const c = c_api.c;
const state_mod = @import("state.zig");

pub const MAX_PROXY_CLIENTS: usize = 256;

pub const ProxyServer = struct {
    allocator: std.mem.Allocator,
    state: *state_mod.AppState,
    socks_fd: c_int,
    http_fd: c_int,
    socks_thread: ?std.Thread = null,
    http_thread: ?std.Thread = null,
    stopping: std.atomic.Value(bool),
    active_clients: std.atomic.Value(usize),

    pub fn start(
        allocator: std.mem.Allocator,
        state: *state_mod.AppState,
        socks_host: []const u8,
        socks_port: u16,
        http_host: []const u8,
        http_port: u16,
    ) !*ProxyServer {
        const socks_fd = try c_api.listenTcp(socks_host, socks_port);
        errdefer c_api.closeFd(socks_fd);

        const http_fd = try c_api.listenTcp(http_host, http_port);
        errdefer c_api.closeFd(http_fd);

        const srv = try allocator.create(ProxyServer);
        errdefer allocator.destroy(srv);
        srv.* = .{
            .allocator = allocator,
            .state = state,
            .socks_fd = socks_fd,
            .http_fd = http_fd,
            .stopping = std.atomic.Value(bool).init(false),
            .active_clients = std.atomic.Value(usize).init(0),
        };

        srv.socks_thread = try std.Thread.spawn(.{}, acceptSocksLoop, .{srv});
        errdefer {
            srv.stopping.store(true, .release);
            c_api.shutdownFd(srv.socks_fd);
            if (srv.socks_thread) |t| {
                t.join();
                srv.socks_thread = null;
            }
        }

        srv.http_thread = try std.Thread.spawn(.{}, acceptHttpLoop, .{srv});
        return srv;
    }

    pub fn stop(self: *ProxyServer, grace_ms: u32) bool {
        self.stopping.store(true, .release);
        c_api.shutdownFd(self.socks_fd);
        c_api.shutdownFd(self.http_fd);
        if (self.socks_thread) |t| {
            t.join();
            self.socks_thread = null;
        }
        if (self.http_thread) |t| {
            t.join();
            self.http_thread = null;
        }
        c_api.closeFd(self.socks_fd);
        c_api.closeFd(self.http_fd);
        self.socks_fd = -1;
        self.http_fd = -1;

        var elapsed: u32 = 0;
        while (elapsed < grace_ms) {
            if (self.active_clients.load(.acquire) == 0) return true;
            c_api.sleepMs(20);
            elapsed += 20;
        }
        return self.active_clients.load(.acquire) == 0;
    }
};

fn acquireProxySlot(srv: *ProxyServer) bool {
    while (true) {
        const cur = srv.active_clients.load(.acquire);
        if (cur >= MAX_PROXY_CLIENTS) return false;
        if (srv.active_clients.cmpxchgWeak(cur, cur + 1, .acq_rel, .acquire) == null) return true;
    }
}

fn acceptSocksLoop(srv: *ProxyServer) void {
    while (!srv.stopping.load(.acquire)) {
        const client_fd = switch (c_api.acceptClientWithTimeout(srv.socks_fd, 500)) {
            .client => |fd| fd,
            .timeout => continue,
            .closed => break,
        };
        if (srv.stopping.load(.acquire) or !acquireProxySlot(srv)) {
            c_api.closeFd(client_fd);
            continue;
        }
        const t = std.Thread.spawn(.{}, handleSocksClient, .{ srv, client_fd }) catch {
            _ = srv.active_clients.fetchSub(1, .acq_rel);
            c_api.closeFd(client_fd);
            continue;
        };
        t.detach();
    }
}

fn acceptHttpLoop(srv: *ProxyServer) void {
    while (!srv.stopping.load(.acquire)) {
        const client_fd = switch (c_api.acceptClientWithTimeout(srv.http_fd, 500)) {
            .client => |fd| fd,
            .timeout => continue,
            .closed => break,
        };
        if (srv.stopping.load(.acquire) or !acquireProxySlot(srv)) {
            c_api.writeAll(client_fd, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") catch {};
            c_api.closeFd(client_fd);
            continue;
        }
        const t = std.Thread.spawn(.{}, handleHttpProxyClient, .{ srv, client_fd }) catch {
            _ = srv.active_clients.fetchSub(1, .acq_rel);
            c_api.closeFd(client_fd);
            continue;
        };
        t.detach();
    }
}

fn handleSocksClient(srv: *ProxyServer, client_fd: c_int) void {
    defer _ = srv.active_clients.fetchSub(1, .acq_rel);
    defer c_api.closeFd(client_fd);
    c_api.setSocketTimeouts(client_fd, 15_000);

    var hdr: [2]u8 = undefined;
    c_api.readExact(client_fd, &hdr) catch return;
    if (hdr[0] != 0x05) return;

    const nmethods: usize = hdr[1];
    if (nmethods == 0) return;
    var methods: [255]u8 = undefined;
    c_api.readExact(client_fd, methods[0..nmethods]) catch return;

    var has_no_auth = false;
    for (methods[0..nmethods]) |m| {
        if (m == 0x00) {
            has_no_auth = true;
            break;
        }
    }
    if (!has_no_auth) {
        c_api.writeAll(client_fd, &[_]u8{ 0x05, 0xff }) catch {};
        return;
    }
    c_api.writeAll(client_fd, &[_]u8{ 0x05, 0x00 }) catch return;

    var req: [4]u8 = undefined;
    c_api.readExact(client_fd, &req) catch return;
    if (req[0] != 0x05) return;
    if (req[1] != 0x01) {
        sendSocksReply(client_fd, 0x07); // Command not supported
        return;
    }

    if (!srv.state.isProxyReady()) {
        sendSocksReply(client_fd, 0x02); // Connection not allowed by ruleset
        return;
    }

    const upstream_fd: c_int = switch (req[3]) {
        0x01 => blk: {
            var addr4: [4]u8 = undefined;
            var port_buf: [2]u8 = undefined;
            c_api.readExact(client_fd, &addr4) catch return;
            c_api.readExact(client_fd, &port_buf) catch return;
            const port = std.mem.readInt(u16, &port_buf, .big);
            break :blk c_api.connectIpv4Bytes(addr4, port, 15_000) catch {
                sendSocksReply(client_fd, 0x05);
                return;
            };
        },
        0x03 => blk: {
            var len_byte: [1]u8 = undefined;
            c_api.readExact(client_fd, &len_byte) catch return;
            const dlen: usize = len_byte[0];
            if (dlen == 0) {
                sendSocksReply(client_fd, 0x01);
                return;
            }
            var domain: [255]u8 = undefined;
            c_api.readExact(client_fd, domain[0..dlen]) catch return;
            var port_buf: [2]u8 = undefined;
            c_api.readExact(client_fd, &port_buf) catch return;
            const port = std.mem.readInt(u16, &port_buf, .big);
            break :blk c_api.connectTcp(domain[0..dlen], port, 15_000) catch {
                sendSocksReply(client_fd, 0x04);
                return;
            };
        },
        0x04 => blk: {
            var addr6: [16]u8 = undefined;
            var port_buf: [2]u8 = undefined;
            c_api.readExact(client_fd, &addr6) catch return;
            c_api.readExact(client_fd, &port_buf) catch return;
            const port = std.mem.readInt(u16, &port_buf, .big);
            break :blk c_api.connectIpv6Bytes(addr6, port, 15_000) catch {
                sendSocksReply(client_fd, 0x05);
                return;
            };
        },
        else => {
            sendSocksReply(client_fd, 0x08); // Address type not supported
            return;
        },
    };
    defer c_api.closeFd(upstream_fd);

    sendSocksReply(client_fd, 0x00);
    // Remove short handshake read timeout before long-lived relay.
    c_api.setSocketTimeouts(client_fd, 0);
    relayBidirectional(srv, client_fd, upstream_fd);
}

fn sendSocksReply(fd: c_int, rep: u8) void {
    const reply = [_]u8{ 0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    c_api.writeAll(fd, &reply) catch {};
}

fn handleHttpProxyClient(srv: *ProxyServer, client_fd: c_int) void {
    defer _ = srv.active_clients.fetchSub(1, .acq_rel);
    defer c_api.closeFd(client_fd);
    c_api.setSocketTimeouts(client_fd, 15_000);

    var buf: [16384]u8 = undefined;
    var total: usize = 0;
    var header_end: ?usize = null;

    while (total < buf.len) {
        const n = c_api.readSome(client_fd, buf[total..]) catch return;
        if (n == 0) return;
        total += n;
        if (std.mem.indexOf(u8, buf[0..total], "\r\n\r\n")) |idx| {
            header_end = idx + 4;
            break;
        }
    }
    const hdr_end = header_end orelse {
        c_api.writeAll(client_fd, "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n") catch {};
        return;
    };

    if (!srv.state.isProxyReady()) {
        c_api.writeAll(
            client_fd,
            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n" ++
                "aTrust tunnel is not connected; open Web UI to complete login.\n",
        ) catch {};
        return;
    }

    const head = buf[0..hdr_end];
    const line_end = std.mem.indexOf(u8, head, "\r\n") orelse return;
    const req_line = head[0..line_end];

    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method = parts.next() orelse return;
    const target = parts.next() orelse return;
    const version = parts.next() orelse "HTTP/1.1";

    if (std.ascii.eqlIgnoreCase(method, "CONNECT")) {
        const hp = parseHostPort(target, 443) catch {
            c_api.writeAll(client_fd, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n") catch {};
            return;
        };
        const upstream_fd = c_api.connectTcp(hp.host, hp.port, 15_000) catch {
            c_api.writeAll(client_fd, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n") catch {};
            return;
        };
        defer c_api.closeFd(upstream_fd);

        c_api.writeAll(client_fd, "HTTP/1.1 200 Connection Established\r\n\r\n") catch return;
        c_api.setSocketTimeouts(client_fd, 0);
        if (total > hdr_end) {
            c_api.writeAll(upstream_fd, buf[hdr_end..total]) catch return;
        }
        relayBidirectional(srv, client_fd, upstream_fd);
        return;
    }

    // Plain HTTP proxy request (e.g. GET http://example.com:8080/path HTTP/1.1)
    const parsed_url = parseAbsoluteHttpUrl(target) catch {
        c_api.writeAll(client_fd, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n") catch {};
        return;
    };
    const upstream_fd = c_api.connectTcp(parsed_url.host, parsed_url.port, 15_000) catch {
        c_api.writeAll(client_fd, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n") catch {};
        return;
    };
    defer c_api.closeFd(upstream_fd);

    const rewritten = rewriteHttpProxyHeader(
        srv.allocator,
        method,
        parsed_url.path,
        version,
        head[line_end + 2 ..],
    ) catch return;
    defer srv.allocator.free(rewritten);

    c_api.writeAll(upstream_fd, rewritten) catch return;
    if (total > hdr_end) {
        c_api.writeAll(upstream_fd, buf[hdr_end..total]) catch return;
    }
    c_api.setSocketTimeouts(client_fd, 0);
    relayBidirectional(srv, client_fd, upstream_fd);
}

pub const HostPort = struct {
    host: []const u8,
    port: u16,
};

pub fn parseHostPort(raw: []const u8, default_port: u16) !HostPort {
    if (raw.len == 0) return error.InvalidHostPort;
    if (raw[0] == '[') {
        const close_idx = std.mem.indexOfScalar(u8, raw, ']') orelse return error.InvalidHostPort;
        const host = raw[1..close_idx];
        if (close_idx + 1 == raw.len) return .{ .host = host, .port = default_port };
        if (raw[close_idx + 1] != ':') return error.InvalidHostPort;
        const port = try std.fmt.parseInt(u16, raw[close_idx + 2 ..], 10);
        return .{ .host = host, .port = port };
    }
    if (std.mem.lastIndexOfScalar(u8, raw, ':')) |colon| {
        const host = raw[0..colon];
        if (host.len == 0) return error.InvalidHostPort;
        const port = try std.fmt.parseInt(u16, raw[colon + 1 ..], 10);
        return .{ .host = host, .port = port };
    }
    return .{ .host = raw, .port = default_port };
}

pub const ParsedHttpUrl = struct {
    host: []const u8,
    port: u16,
    path: []const u8,
};

pub fn parseAbsoluteHttpUrl(raw: []const u8) !ParsedHttpUrl {
    const rest = if (std.mem.startsWith(u8, raw, "http://"))
        raw["http://".len..]
    else
        return error.UnsupportedScheme;

    const slash_idx = std.mem.indexOfScalar(u8, rest, '/');
    const query_idx = std.mem.indexOfScalar(u8, rest, '?');
    const split_idx: ?usize = if (slash_idx != null and query_idx != null)
        @min(slash_idx.?, query_idx.?)
    else
        slash_idx orelse query_idx;

    const authority = if (split_idx) |i| rest[0..i] else rest;
    const path = if (split_idx) |i| rest[i..] else "/";
    const hp = try parseHostPort(authority, 80);
    return .{ .host = hp.host, .port = hp.port, .path = path };
}

fn rewriteHttpProxyHeader(
    allocator: std.mem.Allocator,
    method: []const u8,
    path: []const u8,
    version: []const u8,
    rest_headers: []const u8,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    const path_prefix: []const u8 = if (std.mem.startsWith(u8, path, "/")) "" else "/";
    const first = try std.fmt.allocPrint(allocator, "{s} {s}{s} {s}\r\n", .{ method, path_prefix, path, version });
    defer allocator.free(first);
    try out.appendSlice(allocator, first);

    var lines = std.mem.splitSequence(u8, rest_headers, "\r\n");
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (std.ascii.startsWithIgnoreCase(line, "proxy-connection:") or
            std.ascii.startsWithIgnoreCase(line, "proxy-authorization:") or
            std.ascii.startsWithIgnoreCase(line, "connection:"))
        {
            continue;
        }
        try out.appendSlice(allocator, line);
        try out.appendSlice(allocator, "\r\n");
    }
    try out.appendSlice(allocator, "Connection: close\r\n\r\n");
    return try out.toOwnedSlice(allocator);
}

fn relayBidirectional(srv: *const ProxyServer, fd_a: c_int, fd_b: c_int) void {
    c_api.setTcpKeepalive(fd_a, 60, 15, 4);
    c_api.setTcpKeepalive(fd_b, 60, 15, 4);
    var a_open = true;
    var b_open = true;
    var buf: [16384]u8 = undefined;

    while (a_open or b_open) {
        if (srv.stopping.load(.acquire) or !srv.state.isProxyReady()) break;

        var pfds: [2]c.pollfd = undefined;
        var nfds: c.nfds_t = 0;
        var idx_a: ?usize = null;
        var idx_b: ?usize = null;

        if (a_open) {
            idx_a = nfds;
            pfds[nfds] = .{ .fd = fd_a, .events = c.POLL.IN, .revents = 0 };
            nfds += 1;
        }
        if (b_open) {
            idx_b = nfds;
            pfds[nfds] = .{ .fd = fd_b, .events = c.POLL.IN, .revents = 0 };
            nfds += 1;
        }
        if (nfds == 0) break;

        const rc = c.poll(&pfds, nfds, 1_000);
        if (rc < 0) {
            if (c_api.errnoVal() == @backingInt(c.E.INTR)) continue;
            break;
        }
        if (rc == 0) continue;

        if (idx_a) |ia| {
            const ev = pfds[ia].revents;
            if ((ev & (c.POLL.IN | c.POLL.HUP | c.POLL.ERR)) != 0) {
                const n = c_api.readSome(fd_a, &buf) catch 0;
                if (n == 0) {
                    a_open = false;
                    _ = c.shutdown(fd_b, c.SHUT.WR);
                } else {
                    c_api.writeAll(fd_b, buf[0..n]) catch break;
                }
            }
        }

        if (idx_b) |ib| {
            const ev = pfds[ib].revents;
            if ((ev & (c.POLL.IN | c.POLL.HUP | c.POLL.ERR)) != 0) {
                const n = c_api.readSome(fd_b, &buf) catch 0;
                if (n == 0) {
                    b_open = false;
                    _ = c.shutdown(fd_a, c.SHUT.WR);
                } else {
                    c_api.writeAll(fd_a, buf[0..n]) catch break;
                }
            }
        }
    }
}

test "parseHostPort and parseAbsoluteHttpUrl" {
    const alloc = std.testing.allocator;
    const hp1 = try parseHostPort("internal.corp:8443", 443);
    try std.testing.expectEqualStrings("internal.corp", hp1.host);
    try std.testing.expectEqual(@as(u16, 8443), hp1.port);

    const hp2 = try parseHostPort("[::1]:9000", 80);
    try std.testing.expectEqualStrings("::1", hp2.host);
    try std.testing.expectEqual(@as(u16, 9000), hp2.port);

    const u = try parseAbsoluteHttpUrl("http://127.0.0.1:18080/api/status");
    try std.testing.expectEqualStrings("127.0.0.1", u.host);
    try std.testing.expectEqual(@as(u16, 18080), u.port);
    try std.testing.expectEqualStrings("/api/status", u.path);

    const uq = try parseAbsoluteHttpUrl("http://example.com?a=1");
    try std.testing.expectEqualStrings("example.com", uq.host);
    try std.testing.expectEqualStrings("?a=1", uq.path);

    const rw = try rewriteHttpProxyHeader(alloc, "GET", uq.path, "HTTP/1.1", "Host: example.com\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\n");
    defer alloc.free(rw);
    try std.testing.expect(std.mem.startsWith(u8, rw, "GET /?a=1 HTTP/1.1\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, rw, "Connection: close\r\n\r\n") != null);
}

test "ProxyServer start and graceful stop join cleanly" {
    const alloc = std.testing.allocator;
    var st = try state_mod.AppState.init(alloc, .{
        .backend = .atrust,
        .server = "https://vpn.example.com",
        .mock_sdk = true,
    });
    defer st.deinit();

    const srv = try ProxyServer.start(alloc, &st, "127.0.0.1", 0, "127.0.0.1", 0);
    try std.testing.expect(srv.stop(1000));
    alloc.destroy(srv);
}

test "relayBidirectional closes active relay when proxy becomes not ready" {
    const alloc = std.testing.allocator;
    var st = try state_mod.AppState.init(alloc, .{
        .backend = .atrust,
        .server = "https://vpn.example.com",
        .mock_sdk = true,
    });
    defer st.deinit();
    st.proxy_ready_atomic.store(true, .release);

    const listen_fd = try c_api.listenTcp("127.0.0.1", 0);
    defer c_api.closeFd(listen_fd);

    var addr: c.sockaddr.in = undefined;
    var addr_len: c.socklen_t = @sizeOf(c.sockaddr.in);
    try std.testing.expectEqual(@as(c_int, 0), c.getsockname(listen_fd, @ptrCast(&addr), &addr_len));
    const port = std.mem.bigToNative(u16, addr.port);

    const c1 = try c_api.connectTcp("127.0.0.1", port, 2_000);
    defer c_api.closeFd(c1);
    const s1 = c_api.acceptClient(listen_fd) orelse return error.AcceptFailed;
    defer c_api.closeFd(s1);

    const c2 = try c_api.connectTcp("127.0.0.1", port, 2_000);
    defer c_api.closeFd(c2);
    const s2 = c_api.acceptClient(listen_fd) orelse return error.AcceptFailed;
    defer c_api.closeFd(s2);

    const srv = ProxyServer{
        .allocator = alloc,
        .state = &st,
        .socks_fd = -1,
        .http_fd = -1,
        .stopping = std.atomic.Value(bool).init(false),
        .active_clients = std.atomic.Value(usize).init(0),
    };

    var done = std.atomic.Value(bool).init(false);
    const RelayRunner = struct {
        fn run(s: *const ProxyServer, a: c_int, b: c_int, flag: *std.atomic.Value(bool)) void {
            relayBidirectional(s, a, b);
            flag.store(true, .release);
        }
    };
    const t = try std.Thread.spawn(.{}, RelayRunner.run, .{ &srv, s1, s2, &done });
    c_api.sleepMs(100);
    try std.testing.expect(!done.load(.acquire));

    st.proxy_ready_atomic.store(false, .release);
    t.join();
    try std.testing.expect(done.load(.acquire));
}
