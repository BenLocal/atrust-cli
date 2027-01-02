const std = @import("std");
const c_api = @import("c_api.zig");

const DEFAULT_HTTP_TIMEOUT_MS: i32 = 15_000;
const LOGIN_HTTP_TIMEOUT_MS: i32 = 90_000;

pub const Endpoint = struct {
    host: []const u8,
    port: u16,
    base_path: []const u8,
};

pub const ApiResponse = struct {
    status: u16,
    body: []u8,

    pub fn deinit(self: *ApiResponse, allocator: std.mem.Allocator) void {
        allocator.free(self.body);
    }
};

pub fn parseEndpoint(raw: []const u8) !Endpoint {
    var rest = raw;
    if (std.mem.startsWith(u8, rest, "http://")) {
        rest = rest["http://".len..];
    } else if (std.mem.startsWith(u8, rest, "https://")) {
        return error.HttpsNotSupportedForControlApi;
    }

    const slash = std.mem.indexOfScalar(u8, rest, '/');
    const authority = if (slash) |i| rest[0..i] else rest;
    const base_path = if (slash) |i| std.mem.trimEnd(u8, rest[i..], "/") else "";

    if (authority.len == 0) return error.InvalidEndpoint;
    if (authority[0] == '[') {
        const close = std.mem.indexOfScalar(u8, authority, ']') orelse return error.InvalidEndpoint;
        const host = authority[1..close];
        if (host.len == 0) return error.InvalidEndpoint;
        if (close + 1 == authority.len) {
            return .{ .host = host, .port = 8080, .base_path = base_path };
        }
        if (authority[close + 1] != ':') return error.InvalidEndpoint;
        const port = try std.fmt.parseInt(u16, authority[close + 2 ..], 10);
        return .{ .host = host, .port = port, .base_path = base_path };
    }

    if (std.mem.lastIndexOfScalar(u8, authority, ':')) |colon| {
        const host = authority[0..colon];
        const port = try std.fmt.parseInt(u16, authority[colon + 1 ..], 10);
        return .{ .host = host, .port = port, .base_path = base_path };
    }
    return .{ .host = authority, .port = 8080, .base_path = base_path };
}

pub fn request(
    allocator: std.mem.Allocator,
    api_url: []const u8,
    method: []const u8,
    path: []const u8,
    body: ?[]const u8,
    token: ?[]const u8,
) !ApiResponse {
    const ep = try parseEndpoint(api_url);
    const fd = try c_api.connectTcp(ep.host, ep.port, 10_000);
    defer c_api.closeFd(fd);
    c_api.setSocketTimeouts(
        fd,
        if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, path, "/api/login"))
            LOGIN_HTTP_TIMEOUT_MS
        else
            DEFAULT_HTTP_TIMEOUT_MS,
    );

    var req_buf: std.ArrayList(u8) = .empty;
    defer req_buf.deinit(allocator);

    const payload = body orelse "";
    const header = try std.fmt.allocPrint(
        allocator,
        "{s} {s}{s} HTTP/1.1\r\nHost: {s}:{d}\r\nConnection: close\r\n",
        .{ method, ep.base_path, path, ep.host, ep.port },
    );
    defer allocator.free(header);
    try req_buf.appendSlice(allocator, header);

    if (token) |tok| {
        const auth_hdr = try std.fmt.allocPrint(allocator, "X-Auth-Token: {s}\r\n", .{tok});
        defer allocator.free(auth_hdr);
        try req_buf.appendSlice(allocator, auth_hdr);
    }

    if (body != null) {
        const c_hdr = try std.fmt.allocPrint(
            allocator,
            "Content-Type: application/json\r\nContent-Length: {d}\r\n",
            .{payload.len},
        );
        defer allocator.free(c_hdr);
        try req_buf.appendSlice(allocator, c_hdr);
    }
    try req_buf.appendSlice(allocator, "\r\n");
    if (payload.len > 0) {
        try req_buf.appendSlice(allocator, payload);
    }

    try c_api.writeAll(fd, req_buf.items);

    var raw_resp: std.ArrayList(u8) = .empty;
    defer raw_resp.deinit(allocator);

    var tmp: [4096]u8 = undefined;
    while (true) {
        const n = c_api.readSome(fd, &tmp) catch break;
        if (n == 0) break;
        try raw_resp.appendSlice(allocator, tmp[0..n]);
    }

    const hdr_end = std.mem.indexOf(u8, raw_resp.items, "\r\n\r\n") orelse return error.InvalidHttpResponse;
    const head = raw_resp.items[0..hdr_end];
    const resp_body = raw_resp.items[hdr_end + 4 ..];

    const first_end = std.mem.indexOf(u8, head, "\r\n") orelse head.len;
    const status_line = head[0..first_end];
    var sp = std.mem.splitScalar(u8, status_line, ' ');
    _ = sp.next();
    const code_str = sp.next() orelse return error.InvalidHttpResponse;
    const status_code = try std.fmt.parseInt(u16, code_str, 10);

    return .{
        .status = status_code,
        .body = try allocator.dupe(u8, resp_body),
    };
}

test "parseEndpoint extracts host port and base path" {
    const ep = try parseEndpoint("http://127.0.0.1:18080/sub/");
    try std.testing.expectEqualStrings("127.0.0.1", ep.host);
    try std.testing.expectEqual(@as(u16, 18080), ep.port);
    try std.testing.expectEqualStrings("/sub", ep.base_path);

    const ipv6 = try parseEndpoint("http://[::1]:18080/sub/");
    try std.testing.expectEqualStrings("::1", ipv6.host);
    try std.testing.expectEqual(@as(u16, 18080), ipv6.port);
    try std.testing.expectEqualStrings("/sub", ipv6.base_path);
}
