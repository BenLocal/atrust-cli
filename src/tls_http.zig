const std = @import("std");
const builtin = @import("builtin");
const c_api = @import("c_api.zig");
const c = c_api.c;

const SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55;
const TLSEXT_NAMETYPE_host_name: c_long = 0;

const FnTlsClientMethod = *const fn () callconv(.c) ?*anyopaque;
const FnSslCtxNew = *const fn (?*anyopaque) callconv(.c) ?*anyopaque;
const FnSslCtxFree = *const fn (?*anyopaque) callconv(.c) void;
const FnSslCtxSetVerify = *const fn (?*anyopaque, c_int, ?*anyopaque) callconv(.c) void;
const FnSslCtxSetCipherList = *const fn (?*anyopaque, [*:0]const u8) callconv(.c) c_int;
const FnSslNew = *const fn (?*anyopaque) callconv(.c) ?*anyopaque;
const FnSslFree = *const fn (?*anyopaque) callconv(.c) void;
const FnSslSetFd = *const fn (?*anyopaque, c_int) callconv(.c) c_int;
const FnSslCtrl = *const fn (?*anyopaque, c_int, c_long, ?*anyopaque) callconv(.c) c_long;
const FnSslConnect = *const fn (?*anyopaque) callconv(.c) c_int;
const FnSslRead = *const fn (?*anyopaque, [*]u8, c_int) callconv(.c) c_int;
const FnSslWrite = *const fn (?*anyopaque, [*]const u8, c_int) callconv(.c) c_int;
const FnSslShutdown = *const fn (?*anyopaque) callconv(.c) c_int;
const FnSslGetError = *const fn (?*const anyopaque, c_int) callconv(.c) c_int;

/// Dynamically loaded OpenSSL client context used to speak TLSv1.2 (including static RSA ciphers)
/// with Sangfor ECAgent (`127.0.0.1:54530`) and self-signed VPN portals.
pub const TlsLib = struct {
    handle: *anyopaque,
    ctx: *anyopaque,
    ssl_ctx_free: FnSslCtxFree,
    ssl_new: FnSslNew,
    ssl_free: FnSslFree,
    ssl_set_fd: FnSslSetFd,
    ssl_ctrl: FnSslCtrl,
    ssl_connect: FnSslConnect,
    ssl_read: FnSslRead,
    ssl_write: FnSslWrite,
    ssl_shutdown: FnSslShutdown,
    ssl_get_error: FnSslGetError,

    fn loadSymbol(comptime T: type, handle: *anyopaque, sym_name: [*:0]const u8) !T {
        const ptr = c.dlsym(handle, sym_name) orelse return error.MissingSslSymbol;
        return @ptrCast(@alignCast(ptr));
    }

    pub fn open() !TlsLib {
        const darwin_candidates = [_][*:0]const u8{
            "/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib",
            "/opt/homebrew/lib/libssl.3.dylib",
            "/usr/local/opt/openssl@3/lib/libssl.3.dylib",
            "/usr/local/lib/libssl.3.dylib",
            "libssl.3.dylib",
            "libssl.1.1.dylib",
            "libssl.dylib",
        };
        const linux_candidates = [_][*:0]const u8{
            "libssl.so.3",
            "libssl.so.1.1",
            "libssl.so",
        };
        const candidates: []const [*:0]const u8 = if (builtin.os.tag.isDarwin())
            &darwin_candidates
        else
            &linux_candidates;

        var handle: ?*anyopaque = null;
        for (candidates) |lib_name| {
            handle = c.dlopen(lib_name, c_api.RTLD_NOW_GLOBAL);
            if (handle != null) break;
        }
        const h = handle orelse return error.LibSslNotFound;
        errdefer _ = c.dlclose(h);

        const tls_client_method = try loadSymbol(FnTlsClientMethod, h, "TLS_client_method");
        const ssl_ctx_new = try loadSymbol(FnSslCtxNew, h, "SSL_CTX_new");
        const ssl_ctx_free = try loadSymbol(FnSslCtxFree, h, "SSL_CTX_free");
        const ssl_ctx_set_verify = try loadSymbol(FnSslCtxSetVerify, h, "SSL_CTX_set_verify");
        const ssl_ctx_set_cipher_list = try loadSymbol(FnSslCtxSetCipherList, h, "SSL_CTX_set_cipher_list");
        const ssl_new = try loadSymbol(FnSslNew, h, "SSL_new");
        const ssl_free = try loadSymbol(FnSslFree, h, "SSL_free");
        const ssl_set_fd = try loadSymbol(FnSslSetFd, h, "SSL_set_fd");
        const ssl_ctrl = try loadSymbol(FnSslCtrl, h, "SSL_ctrl");
        const ssl_connect = try loadSymbol(FnSslConnect, h, "SSL_connect");
        const ssl_read = try loadSymbol(FnSslRead, h, "SSL_read");
        const ssl_write = try loadSymbol(FnSslWrite, h, "SSL_write");
        const ssl_shutdown = try loadSymbol(FnSslShutdown, h, "SSL_shutdown");
        const ssl_get_error = try loadSymbol(FnSslGetError, h, "SSL_get_error");

        const method = tls_client_method() orelse return error.SslCtxInitFailed;
        const ctx = ssl_ctx_new(method) orelse return error.SslCtxInitFailed;
        errdefer ssl_ctx_free(ctx);

        // Local ECAgent and many corporate VPN portals use self-signed certificates.
        ssl_ctx_set_verify(ctx, 0, null);
        // Allow legacy/static RSA cipher suites (e.g. AES256-GCM-SHA384 on OpenSSL 1.0.2j ECAgent).
        if (ssl_ctx_set_cipher_list(ctx, "ALL:@SECLEVEL=0") != 1) {
            _ = ssl_ctx_set_cipher_list(ctx, "DEFAULT");
        }

        return .{
            .handle = h,
            .ctx = ctx,
            .ssl_ctx_free = ssl_ctx_free,
            .ssl_new = ssl_new,
            .ssl_free = ssl_free,
            .ssl_set_fd = ssl_set_fd,
            .ssl_ctrl = ssl_ctrl,
            .ssl_connect = ssl_connect,
            .ssl_read = ssl_read,
            .ssl_write = ssl_write,
            .ssl_shutdown = ssl_shutdown,
            .ssl_get_error = ssl_get_error,
        };
    }

    pub fn deinit(self: *TlsLib) void {
        self.ssl_ctx_free(self.ctx);
        _ = c.dlclose(self.handle);
    }

    fn writeAllSsl(self: *const TlsLib, ssl: *anyopaque, data: []const u8) !void {
        var sent: usize = 0;
        while (sent < data.len) {
            const chunk_len: c_int = @intCast(@min(data.len - sent, 16384));
            const n = self.ssl_write(ssl, data.ptr + sent, chunk_len);
            if (n <= 0) {
                const err_code = self.ssl_get_error(ssl, n);
                if (err_code == 5 and c_api.errnoVal() == @backingInt(c.E.INTR)) continue;
                if (err_code == 2 or err_code == 3 or c_api.errnoVal() == @backingInt(c.E.AGAIN)) {
                    return error.Timeout;
                }
                return error.TlsWriteFailed;
            }
            sent += @intCast(n);
        }
    }

    fn readSomeSsl(self: *const TlsLib, ssl: *anyopaque, buf: []u8) !usize {
        while (true) {
            const n = self.ssl_read(ssl, buf.ptr, @intCast(buf.len));
            if (n > 0) return @intCast(n);
            if (n == 0) return 0;
            const err_code = self.ssl_get_error(ssl, n);
            if (err_code == 6) return 0; // SSL_ERROR_ZERO_RETURN
            if (err_code == 5 and c_api.errnoVal() == @backingInt(c.E.INTR)) continue;
            if (err_code == 2 or err_code == 3 or c_api.errnoVal() == @backingInt(c.E.AGAIN)) {
                return error.Timeout;
            }
            return error.TlsReadFailed;
        }
    }
};

pub const ParsedUrl = struct {
    is_https: bool,
    host: []const u8,
    port: u16,
    path: []const u8,
};

pub fn parseUrl(raw: []const u8) !ParsedUrl {
    var is_https = true;
    var rest = raw;
    if (std.mem.startsWith(u8, rest, "https://")) {
        is_https = true;
        rest = rest["https://".len..];
    } else if (std.mem.startsWith(u8, rest, "http://")) {
        is_https = false;
        rest = rest["http://".len..];
    } else if (std.mem.indexOf(u8, rest, "://") != null) {
        return error.UnsupportedScheme;
    }

    const slash_idx = std.mem.indexOfScalar(u8, rest, '/');
    const query_idx = std.mem.indexOfScalar(u8, rest, '?');
    const split_idx: ?usize = if (slash_idx != null and query_idx != null)
        @min(slash_idx.?, query_idx.?)
    else
        slash_idx orelse query_idx;

    const authority = if (split_idx) |i| rest[0..i] else rest;
    const path = if (split_idx) |i| rest[i..] else "/";
    if (authority.len == 0) return error.InvalidUrl;

    const default_port: u16 = if (is_https) 443 else 80;
    if (authority[0] == '[') {
        const close_idx = std.mem.indexOfScalar(u8, authority, ']') orelse return error.InvalidUrl;
        const host = authority[1..close_idx];
        if (host.len == 0) return error.InvalidUrl;
        if (close_idx + 1 == authority.len) {
            return .{ .is_https = is_https, .host = host, .port = default_port, .path = path };
        }
        if (authority[close_idx + 1] != ':') return error.InvalidUrl;
        const port = try std.fmt.parseInt(u16, authority[close_idx + 2 ..], 10);
        return .{ .is_https = is_https, .host = host, .port = port, .path = path };
    }

    if (std.mem.lastIndexOfScalar(u8, authority, ':')) |colon| {
        const host = authority[0..colon];
        if (host.len == 0) return error.InvalidUrl;
        const port = try std.fmt.parseInt(u16, authority[colon + 1 ..], 10);
        return .{ .is_https = is_https, .host = host, .port = port, .path = path };
    }
    return .{ .is_https = is_https, .host = authority, .port = default_port, .path = path };
}

pub fn urlEncode(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    const hex = "0123456789ABCDEF";
    for (input) |b| {
        const unreserved = (b >= 'A' and b <= 'Z') or
            (b >= 'a' and b <= 'z') or
            (b >= '0' and b <= '9') or
            b == '-' or b == '_' or b == '.' or b == '~';
        if (unreserved) {
            try out.append(allocator, b);
        } else {
            try out.append(allocator, '%');
            try out.append(allocator, hex[b >> 4]);
            try out.append(allocator, hex[b & 0x0f]);
        }
    }
    return try out.toOwnedSlice(allocator);
}

pub const RequestOptions = struct {
    method: []const u8 = "GET",
    url: []const u8,
    body: ?[]const u8 = null,
    content_type: []const u8 = "application/x-www-form-urlencoded",
    cookie: ?[]const u8 = null,
    timeout_ms: i32 = 15_000,
};

pub const HttpResponse = struct {
    status: u16,
    content_type: ?[]u8 = null,
    set_cookie_twfid: ?[]u8 = null,
    body: []u8,

    pub fn deinit(self: *HttpResponse, allocator: std.mem.Allocator) void {
        if (self.content_type) |v| allocator.free(v);
        if (self.set_cookie_twfid) |v| allocator.free(v);
        allocator.free(self.body);
    }
};

fn isIpLiteral(host: []const u8) bool {
    if (std.mem.indexOfScalar(u8, host, ':') != null) return true;
    for (host) |ch| {
        if ((ch < '0' or ch > '9') and ch != '.') return false;
    }
    return host.len > 0;
}

pub fn request(
    allocator: std.mem.Allocator,
    tls_opt: ?*const TlsLib,
    opts: RequestOptions,
) !HttpResponse {
    const parsed = try parseUrl(opts.url);
    const fd = try c_api.connectTcp(parsed.host, parsed.port, opts.timeout_ms);
    defer c_api.closeFd(fd);
    c_api.setSocketTimeouts(fd, opts.timeout_ms);

    var ssl_handle: ?*anyopaque = null;
    defer if (ssl_handle) |ssl| {
        if (tls_opt) |t| {
            _ = t.ssl_shutdown(ssl);
            t.ssl_free(ssl);
        }
    };

    if (parsed.is_https) {
        const tls = tls_opt orelse return error.TlsNotInitialized;
        const ssl = tls.ssl_new(tls.ctx) orelse return error.SslInitFailed;
        ssl_handle = ssl;

        if (tls.ssl_set_fd(ssl, fd) != 1) return error.SslInitFailed;
        if (!isIpLiteral(parsed.host)) {
            const host_z = try allocator.dupeSentinel(u8, parsed.host, 0);
            defer allocator.free(host_z);
            _ = tls.ssl_ctrl(ssl, SSL_CTRL_SET_TLSEXT_HOSTNAME, TLSEXT_NAMETYPE_host_name, @ptrCast(@constCast(host_z.ptr)));
        }
        if (tls.ssl_connect(ssl) != 1) return error.TlsHandshakeFailed;
    }

    var req_buf: std.ArrayList(u8) = .empty;
    defer req_buf.deinit(allocator);

    const req_path = if (std.mem.startsWith(u8, parsed.path, "/"))
        parsed.path
    else blk: {
        // Handle "?query" without leading "/"
        break :blk parsed.path;
    };
    const path_prefix: []const u8 = if (std.mem.startsWith(u8, req_path, "/")) "" else "/";

    const host_hdr = if ((parsed.is_https and parsed.port == 443) or (!parsed.is_https and parsed.port == 80))
        try allocator.dupe(u8, parsed.host)
    else if (std.mem.indexOfScalar(u8, parsed.host, ':') != null)
        try std.fmt.allocPrint(allocator, "[{s}]:{d}", .{ parsed.host, parsed.port })
    else
        try std.fmt.allocPrint(allocator, "{s}:{d}", .{ parsed.host, parsed.port });
    defer allocator.free(host_hdr);

    const first = try std.fmt.allocPrint(
        allocator,
        "{s} {s}{s} HTTP/1.1\r\nHost: {s}\r\nUser-Agent: atrust-cli/0.1\r\nAccept: */*\r\nConnection: close\r\n",
        .{ opts.method, path_prefix, req_path, host_hdr },
    );
    defer allocator.free(first);
    try req_buf.appendSlice(allocator, first);

    if (opts.cookie) |cookie| {
        if (cookie.len > 0) {
            const c_hdr = try std.fmt.allocPrint(allocator, "Cookie: {s}\r\n", .{cookie});
            defer allocator.free(c_hdr);
            try req_buf.appendSlice(allocator, c_hdr);
        }
    }

    const body_bytes = opts.body orelse "";
    if (opts.body != null) {
        const b_hdr = try std.fmt.allocPrint(
            allocator,
            "Content-Type: {s}\r\nContent-Length: {d}\r\n",
            .{ opts.content_type, body_bytes.len },
        );
        defer allocator.free(b_hdr);
        try req_buf.appendSlice(allocator, b_hdr);
    }
    try req_buf.appendSlice(allocator, "\r\n");
    if (body_bytes.len > 0) {
        try req_buf.appendSlice(allocator, body_bytes);
    }

    if (ssl_handle) |ssl| {
        try tls_opt.?.writeAllSsl(ssl, req_buf.items);
    } else {
        try c_api.writeAll(fd, req_buf.items);
    }

    var raw_resp: std.ArrayList(u8) = .empty;
    defer raw_resp.deinit(allocator);

    var hdr_end_opt: ?usize = null;
    var expected_cl: ?usize = null;
    var header_chunked = false;

    var tmp: [8192]u8 = undefined;
    while (raw_resp.items.len < 4 * 1024 * 1024) {
        const n = if (ssl_handle) |ssl|
            tls_opt.?.readSomeSsl(ssl, &tmp) catch |err| {
                if (hdr_end_opt != null) break;
                return err;
            }
        else
            c_api.readSome(fd, &tmp) catch |err| {
                if (hdr_end_opt != null) break;
                return err;
            };
        if (n == 0) break;
        try raw_resp.appendSlice(allocator, tmp[0..n]);

        if (hdr_end_opt == null) {
            if (std.mem.indexOf(u8, raw_resp.items, "\r\n\r\n")) |idx| {
                const he = idx + 4;
                hdr_end_opt = he;
                const hslice = raw_resp.items[0..idx];
                const fe = std.mem.indexOf(u8, hslice, "\r\n") orelse hslice.len;
                if (fe + 2 <= hslice.len) {
                    var hlines = std.mem.splitSequence(u8, hslice[fe + 2 ..], "\r\n");
                    while (hlines.next()) |line| {
                        if (std.ascii.startsWithIgnoreCase(line, "content-length:")) {
                            const v = std.mem.trim(u8, line["content-length:".len..], " \t");
                            expected_cl = std.fmt.parseInt(usize, v, 10) catch null;
                        } else if (std.ascii.startsWithIgnoreCase(line, "transfer-encoding:")) {
                            const v = std.mem.trim(u8, line["transfer-encoding:".len..], " \t");
                            if (std.ascii.findIgnoreCase(v, "chunked") != null) {
                                header_chunked = true;
                            }
                        }
                    }
                }
            }
        }

        if (hdr_end_opt) |he| {
            if (expected_cl) |cl| {
                if (raw_resp.items.len >= he + cl) break;
            } else if (header_chunked) {
                if (isChunkedComplete(raw_resp.items[he..])) break;
            }
        }
    }

    const hdr_end = hdr_end_opt orelse return error.InvalidHttpResponse;
    const head = raw_resp.items[0 .. hdr_end - 4];
    const raw_body = raw_resp.items[hdr_end..];

    const first_end = std.mem.indexOf(u8, head, "\r\n") orelse head.len;
    const status_line = head[0..first_end];
    var sp = std.mem.splitScalar(u8, status_line, ' ');
    _ = sp.next();
    const code_str = sp.next() orelse return error.InvalidHttpResponse;
    const status_code = try std.fmt.parseInt(u16, code_str, 10);

    var content_type: ?[]u8 = null;
    errdefer if (content_type) |v| allocator.free(v);
    var set_cookie_twfid: ?[]u8 = null;
    errdefer if (set_cookie_twfid) |v| allocator.free(v);
    var is_chunked = false;
    var content_length: ?usize = null;

    if (first_end + 2 <= head.len) {
        var lines = std.mem.splitSequence(u8, head[first_end + 2 ..], "\r\n");
        while (lines.next()) |line| {
            if (line.len == 0) continue;
            if (std.ascii.startsWithIgnoreCase(line, "content-type:")) {
                if (content_type == null) {
                    const val = std.mem.trim(u8, line["content-type:".len..], " \t");
                    content_type = try allocator.dupe(u8, val);
                }
            } else if (std.ascii.startsWithIgnoreCase(line, "transfer-encoding:")) {
                const val = std.mem.trim(u8, line["transfer-encoding:".len..], " \t");
                if (std.ascii.findIgnoreCase(val, "chunked") != null) {
                    is_chunked = true;
                }
            } else if (std.ascii.startsWithIgnoreCase(line, "content-length:")) {
                const val = std.mem.trim(u8, line["content-length:".len..], " \t");
                content_length = std.fmt.parseInt(usize, val, 10) catch null;
            } else if (std.ascii.startsWithIgnoreCase(line, "set-cookie:")) {
                const val = std.mem.trim(u8, line["set-cookie:".len..], " \t");
                if (extractCookieValue(val, "TWFID")) |twf| {
                    if (set_cookie_twfid) |old| allocator.free(old);
                    set_cookie_twfid = try allocator.dupe(u8, twf);
                }
            }
        }
    }

    const decoded_body = if (is_chunked)
        try decodeChunkedBody(allocator, raw_body)
    else if (content_length) |cl|
        try allocator.dupe(u8, raw_body[0..@min(cl, raw_body.len)])
    else
        try allocator.dupe(u8, raw_body);

    return .{
        .status = status_code,
        .content_type = content_type,
        .set_cookie_twfid = set_cookie_twfid,
        .body = decoded_body,
    };
}

fn extractCookieValue(set_cookie_val: []const u8, name: []const u8) ?[]const u8 {
    const semi = std.mem.indexOfScalar(u8, set_cookie_val, ';');
    const pair = std.mem.trim(u8, if (semi) |i| set_cookie_val[0..i] else set_cookie_val, " \t");
    const eq = std.mem.indexOfScalar(u8, pair, '=') orelse return null;
    const k = std.mem.trim(u8, pair[0..eq], " \t");
    if (!std.ascii.eqlIgnoreCase(k, name)) return null;
    return std.mem.trim(u8, pair[eq + 1 ..], " \t");
}

fn isChunkedComplete(raw: []const u8) bool {
    var pos: usize = 0;
    while (pos < raw.len) {
        const line_rel = std.mem.indexOf(u8, raw[pos..], "\r\n") orelse return false;
        const size_line_raw = raw[pos .. pos + line_rel];
        const semi = std.mem.indexOfScalar(u8, size_line_raw, ';');
        const size_hex = std.mem.trim(u8, if (semi) |i| size_line_raw[0..i] else size_line_raw, " \t");
        if (size_hex.len == 0) {
            pos += line_rel + 2;
            continue;
        }
        const chunk_size = std.fmt.parseInt(usize, size_hex, 16) catch return false;
        pos += line_rel + 2;
        if (chunk_size == 0) {
            return pos + 2 <= raw.len and raw[pos] == '\r' and raw[pos + 1] == '\n';
        }
        if (pos + chunk_size + 2 > raw.len) return false;
        pos += chunk_size + 2;
    }
    return false;
}

pub fn decodeChunkedBody(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var pos: usize = 0;
    while (pos < raw.len) {
        const line_rel = std.mem.indexOf(u8, raw[pos..], "\r\n") orelse break;
        const size_line_raw = raw[pos .. pos + line_rel];
        const semi = std.mem.indexOfScalar(u8, size_line_raw, ';');
        const size_hex = std.mem.trim(u8, if (semi) |i| size_line_raw[0..i] else size_line_raw, " \t");
        if (size_hex.len == 0) {
            pos += line_rel + 2;
            continue;
        }
        const chunk_size = std.fmt.parseInt(usize, size_hex, 16) catch return error.InvalidChunkedBody;
        pos += line_rel + 2;
        if (chunk_size == 0) break;
        if (pos + chunk_size > raw.len) return error.InvalidChunkedBody;
        try out.appendSlice(allocator, raw[pos .. pos + chunk_size]);
        pos += chunk_size;
        if (pos + 2 <= raw.len and raw[pos] == '\r' and raw[pos + 1] == '\n') {
            pos += 2;
        }
    }
    return try out.toOwnedSlice(allocator);
}

test "parseUrl handles https, http, ipv6, and query" {
    const p1 = try parseUrl("https://vpn.example.com/por/login_auth.csp?a=1");
    try std.testing.expect(p1.is_https);
    try std.testing.expectEqualStrings("vpn.example.com", p1.host);
    try std.testing.expectEqual(@as(u16, 443), p1.port);
    try std.testing.expectEqualStrings("/por/login_auth.csp?a=1", p1.path);

    const p2 = try parseUrl("http://[::1]:8080?x=1");
    try std.testing.expect(!p2.is_https);
    try std.testing.expectEqualStrings("::1", p2.host);
    try std.testing.expectEqual(@as(u16, 8080), p2.port);
    try std.testing.expectEqualStrings("?x=1", p2.path);
}

test "urlEncode and decodeChunkedBody" {
    const alloc = std.testing.allocator;
    const enc = try urlEncode(alloc, "SET TWFID a+b/c=");
    defer alloc.free(enc);
    try std.testing.expectEqualStrings("SET%20TWFID%20a%2Bb%2Fc%3D", enc);

    const chunked = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    const decoded = try decodeChunkedBody(alloc, chunked);
    defer alloc.free(decoded);
    try std.testing.expectEqualStrings("hello world", decoded);
}

test "TlsLib opens system libssl" {
    var tls = try TlsLib.open();
    defer tls.deinit();
}
