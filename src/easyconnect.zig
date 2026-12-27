const std = @import("std");
const c_api = @import("c_api.zig");
const sdk_mod = @import("sdk.zig");
const tls_http = @import("tls_http.zig");

pub const DEFAULT_ECAGENT_PORT: u16 = 54530;
pub const EC_MD5_SALT = "__md5_salt_for_ecagent_session__";

pub fn md5Hex(input: []const u8) [32]u8 {
    var digest: [16]u8 = undefined;
    std.crypto.hash.Md5.hash(input, &digest, .{});
    const hex_chars = "0123456789abcdef";
    var out: [32]u8 = undefined;
    for (digest, 0..) |b, idx| {
        out[idx * 2] = hex_chars[b >> 4];
        out[idx * 2 + 1] = hex_chars[b & 0x0f];
    }
    return out;
}

/// Encrypts `plaintext` with PKCS#1 v1.5 Type-2 padding using the hex-encoded RSA modulus
/// and public exponent, matching Sangfor `RSAKey.encrypt` / `FixEncryptLength` in `rsa.js`.
pub fn rsaEncryptHex(
    allocator: std.mem.Allocator,
    modulus_hex: []const u8,
    exponent: u64,
    plaintext: []const u8,
) ![]u8 {
    if (modulus_hex.len == 0 or exponent == 0) return error.InvalidRsaKey;

    var n = try std.math.big.int.Managed.init(allocator);
    defer n.deinit();
    try n.setString(16, modulus_hex);

    const bits = n.bitCountAbs();
    if (bits < 64) return error.InvalidRsaKey;
    const mod_bytes = (bits + 7) / 8;
    if (mod_bytes < plaintext.len + 11) return error.PlaintextTooLongForRsa;

    const padded = try allocator.alloc(u8, mod_bytes);
    defer {
        @memset(padded, 0);
        allocator.free(padded);
    }
    padded[0] = 0x00;
    padded[1] = 0x02;
    const pad_len = mod_bytes - 3 - plaintext.len;
    try c_api.fillRandomNonZero(padded[2 .. 2 + pad_len]);
    padded[2 + pad_len] = 0x00;
    @memcpy(padded[3 + pad_len ..], plaintext);

    const hex_chars = "0123456789abcdef";
    const padded_hex = try allocator.alloc(u8, padded.len * 2);
    defer {
        @memset(padded_hex, 0);
        allocator.free(padded_hex);
    }
    for (padded, 0..) |b, idx| {
        padded_hex[idx * 2] = hex_chars[b >> 4];
        padded_hex[idx * 2 + 1] = hex_chars[b & 0x0f];
    }

    var m = try std.math.big.int.Managed.init(allocator);
    defer m.deinit();
    try m.setString(16, padded_hex);

    var res = try std.math.big.int.Managed.init(allocator);
    defer res.deinit();
    try res.set(1);

    var base = try std.math.big.int.Managed.init(allocator);
    defer base.deinit();
    try base.copy(m.toConst());

    var q = try std.math.big.int.Managed.init(allocator);
    defer q.deinit();
    var tmp = try std.math.big.int.Managed.init(allocator);
    defer tmp.deinit();
    var rem = try std.math.big.int.Managed.init(allocator);
    defer rem.deinit();

    // Reduce base mod n once in case m >= n (normally m < n since padded[0] == 0x00).
    try std.math.big.int.Managed.divFloor(&q, &rem, &base, &n);
    try base.copy(rem.toConst());

    var e = exponent;
    while (e > 0) {
        if ((e & 1) == 1) {
            try tmp.mul(&res, &base);
            try std.math.big.int.Managed.divFloor(&q, &rem, &tmp, &n);
            try res.copy(rem.toConst());
        }
        e >>= 1;
        if (e > 0) {
            try tmp.mul(&base, &base);
            try std.math.big.int.Managed.divFloor(&q, &rem, &tmp, &n);
            try base.copy(rem.toConst());
        }
    }

    const raw_hex = try res.toString(allocator, 16, .lower);
    defer allocator.free(raw_hex);

    const targets = [_]usize{ 128, 256, 512, 1024, 2048, 4096 };
    var target_len = raw_hex.len;
    for (targets) |t| {
        if (raw_hex.len <= t) {
            target_len = t;
            break;
        }
    }
    if (target_len == raw_hex.len) {
        return try allocator.dupe(u8, raw_hex);
    }
    const out = try allocator.alloc(u8, target_len);
    const zeros = target_len - raw_hex.len;
    @memset(out[0..zeros], '0');
    @memcpy(out[zeros..], raw_hex);
    return out;
}

pub fn extractXmlTag(allocator: std.mem.Allocator, xml: []const u8, tag: []const u8) !?[]u8 {
    var open_buf: [128]u8 = undefined;
    var close_buf: [128]u8 = undefined;
    const open_tag = std.fmt.bufPrint(&open_buf, "<{s}>", .{tag}) catch return null;
    const close_tag = std.fmt.bufPrint(&close_buf, "</{s}>", .{tag}) catch return null;

    const start_pos = std.mem.indexOf(u8, xml, open_tag) orelse return null;
    const val_start = start_pos + open_tag.len;
    const end_rel = std.mem.indexOf(u8, xml[val_start..], close_tag) orelse return null;
    var val = std.mem.trim(u8, xml[val_start .. val_start + end_rel], " \t\r\n");

    if (std.mem.startsWith(u8, val, "<![CDATA[") and std.mem.endsWith(u8, val, "]]>")) {
        val = val["<![CDATA[".len .. val.len - 3];
        return try allocator.dupe(u8, val);
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < val.len) {
        if (val[i] == '&') {
            if (std.mem.startsWith(u8, val[i..], "&amp;")) {
                try out.append(allocator, '&');
                i += 5;
                continue;
            } else if (std.mem.startsWith(u8, val[i..], "&lt;")) {
                try out.append(allocator, '<');
                i += 4;
                continue;
            } else if (std.mem.startsWith(u8, val[i..], "&gt;")) {
                try out.append(allocator, '>');
                i += 4;
                continue;
            } else if (std.mem.startsWith(u8, val[i..], "&quot;")) {
                try out.append(allocator, '"');
                i += 6;
                continue;
            } else if (std.mem.startsWith(u8, val[i..], "&apos;")) {
                try out.append(allocator, '\'');
                i += 6;
                continue;
            }
        }
        try out.append(allocator, val[i]);
        i += 1;
    }
    return try out.toOwnedSlice(allocator);
}

pub fn unwrapJsonp(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n;");
    const open_paren = std.mem.indexOfScalar(u8, trimmed, '(');
    const close_paren = std.mem.lastIndexOfScalar(u8, trimmed, ')');

    const inner = if (open_paren != null and close_paren != null and close_paren.? > open_paren.?)
        std.mem.trim(u8, trimmed[open_paren.? + 1 .. close_paren.?], " \t\r\n")
    else
        trimmed;

    if (inner.len >= 2 and inner[0] == '"' and inner[inner.len - 1] == '"') {
        const parsed = std.json.parseFromSlice([]const u8, allocator, inner, .{}) catch {
            return try allocator.dupe(u8, inner);
        };
        defer parsed.deinit();
        return try allocator.dupe(u8, parsed.value);
    }
    return try allocator.dupe(u8, inner);
}

const EcAgentResp = struct {
    result: ?std.json.Value = null,
    data: ?std.json.Value = null,
    message: ?[]const u8 = null,
    debug: ?[]const u8 = null,
};

fn jsonValueAsInt(val: ?std.json.Value) ?i64 {
    const v = val orelse return null;
    return switch (v) {
        .integer => |i| i,
        .float => |f| @intFromFloat(f),
        .string => |s| std.fmt.parseInt(i64, std.mem.trim(u8, s, " \t"), 10) catch null,
        else => null,
    };
}

fn jsonValueAsString(val: ?std.json.Value) ?[]const u8 {
    const v = val orelse return null;
    return switch (v) {
        .string => |s| s,
        else => null,
    };
}

fn jsonObjectField(val: ?std.json.Value, key: []const u8) ?std.json.Value {
    const v = val orelse return null;
    return switch (v) {
        .object => |obj| obj.get(key),
        else => null,
    };
}

const EasyConnectReal = struct {
    tls: tls_http.TlsLib,
    configured_ec_port: u16,
    detected_ec_port: ?u16 = null,
    server_url: ?[]u8 = null,
    server_host: ?[]u8 = null,
    server_port: u16 = 443,
    twf_id: ?[]u8 = null,
    ec_token: ?[]u8 = null,
    csrf_rand_code: ?[]u8 = null,
    rsa_key: ?[]u8 = null,
    rsa_exp: u64 = 65537,
    rnd_img_required: bool = false,
    pending_rand_code: ?[]u8 = null,
    totp_v2: bool = false,
    sms_phone_hint: ?[]u8 = null,
    tunnel_started: bool = false,
    connected: bool = false,
    user_status: i32 = 0,
    tunnel_status: i32 = 0,

    fn init(ecagent_port: u16) !EasyConnectReal {
        return .{
            .tls = try tls_http.TlsLib.open(),
            .configured_ec_port = ecagent_port,
        };
    }

    fn deinit(self: *EasyConnectReal, allocator: std.mem.Allocator) void {
        if (self.server_url) |s| allocator.free(s);
        if (self.server_host) |s| allocator.free(s);
        if (self.twf_id) |s| allocator.free(s);
        if (self.ec_token) |s| allocator.free(s);
        if (self.csrf_rand_code) |s| allocator.free(s);
        if (self.rsa_key) |s| allocator.free(s);
        if (self.pending_rand_code) |s| allocator.free(s);
        if (self.sms_phone_hint) |s| allocator.free(s);
        self.tls.deinit();
    }

    fn setStr(allocator: std.mem.Allocator, slot: *?[]u8, val: []const u8) !void {
        const copy = try allocator.dupe(u8, val);
        if (slot.*) |old| allocator.free(old);
        slot.* = copy;
    }

    fn clearStr(allocator: std.mem.Allocator, slot: *?[]u8) void {
        if (slot.*) |old| {
            allocator.free(old);
            slot.* = null;
        }
    }

    fn setTwfId(self: *EasyConnectReal, allocator: std.mem.Allocator, twf: []const u8) !void {
        if (twf.len == 0) return;
        try setStr(allocator, &self.twf_id, twf);

        const salted = try std.fmt.allocPrint(allocator, "{s}{s}", .{ twf, EC_MD5_SALT });
        defer allocator.free(salted);
        const tok_hex = md5Hex(salted);
        try setStr(allocator, &self.ec_token, &tok_hex);
    }

    fn normalizeServer(self: *EasyConnectReal, allocator: std.mem.Allocator, raw_server: []const u8) !void {
        if (raw_server.len == 0) return error.InvalidServerUrl;
        const with_scheme = if (std.mem.startsWith(u8, raw_server, "http://") or std.mem.startsWith(u8, raw_server, "https://"))
            try allocator.dupe(u8, raw_server)
        else
            try std.fmt.allocPrint(allocator, "https://{s}", .{raw_server});
        defer allocator.free(with_scheme);

        const parsed = try tls_http.parseUrl(with_scheme);
        const scheme = if (parsed.is_https) "https" else "http";
        const default_port: u16 = if (parsed.is_https) 443 else 80;
        const base = if (parsed.port == default_port)
            try std.fmt.allocPrint(allocator, "{s}://{s}", .{ scheme, parsed.host })
        else if (std.mem.indexOfScalar(u8, parsed.host, ':') != null)
            try std.fmt.allocPrint(allocator, "{s}://[{s}]:{d}", .{ scheme, parsed.host, parsed.port })
        else
            try std.fmt.allocPrint(allocator, "{s}://{s}:{d}", .{ scheme, parsed.host, parsed.port });
        defer allocator.free(base);

        const changed = if (self.server_url) |cur| !std.mem.eql(u8, cur, base) else true;
        if (changed) {
            try setStr(allocator, &self.server_url, base);
            try setStr(allocator, &self.server_host, parsed.host);
            self.server_port = parsed.port;
            clearStr(allocator, &self.twf_id);
            clearStr(allocator, &self.ec_token);
            clearStr(allocator, &self.csrf_rand_code);
            clearStr(allocator, &self.rsa_key);
            clearStr(allocator, &self.pending_rand_code);
            self.rnd_img_required = false;
            self.totp_v2 = false;
            self.tunnel_started = false;
        }
    }

    fn cookieHeader(self: *const EasyConnectReal, allocator: std.mem.Allocator) !?[]u8 {
        const twf = self.twf_id orelse return null;
        if (twf.len == 0) return null;
        return try std.fmt.allocPrint(allocator, "TWFID={s}", .{twf});
    }

    fn portalRequest(
        self: *EasyConnectReal,
        allocator: std.mem.Allocator,
        method: []const u8,
        path_and_query: []const u8,
        body: ?[]const u8,
    ) !tls_http.HttpResponse {
        const base = self.server_url orelse return error.MissingServerUrl;
        const url = try std.fmt.allocPrint(allocator, "{s}{s}", .{ base, path_and_query });
        defer allocator.free(url);

        const cookie = try self.cookieHeader(allocator);
        defer if (cookie) |c_hdr| allocator.free(c_hdr);

        var resp = try tls_http.request(allocator, &self.tls, .{
            .method = method,
            .url = url,
            .body = body,
            .cookie = cookie,
            .timeout_ms = 15_000,
        });
        errdefer resp.deinit(allocator);

        if (resp.set_cookie_twfid) |twf| {
            try self.setTwfId(allocator, twf);
        }
        return resp;
    }

    fn portalInit(self: *EasyConnectReal, allocator: std.mem.Allocator, server: []const u8) !void {
        try self.normalizeServer(allocator, server);

        var resp = try self.portalRequest(allocator, "GET", "/por/login_auth.csp?apiversion=1", null);
        defer resp.deinit(allocator);

        if (try extractXmlTag(allocator, resp.body, "TwfID")) |twf| {
            defer allocator.free(twf);
            try self.setTwfId(allocator, twf);
        }
        if (try extractXmlTag(allocator, resp.body, "CSRF_RAND_CODE")) |csrf| {
            defer allocator.free(csrf);
            if (csrf.len > 0) try setStr(allocator, &self.csrf_rand_code, csrf);
        }
        if (try extractXmlTag(allocator, resp.body, "RSA_ENCRYPT_KEY")) |k| {
            defer allocator.free(k);
            if (k.len > 0) try setStr(allocator, &self.rsa_key, k);
        }
        if (try extractXmlTag(allocator, resp.body, "RSA_ENCRYPT_EXP")) |exp_s| {
            defer allocator.free(exp_s);
            if (std.fmt.parseInt(u64, exp_s, 10)) |v| {
                if (v > 0) self.rsa_exp = v;
            } else |_| {}
        }
        if (try extractXmlTag(allocator, resp.body, "RndImg")) |r_s| {
            defer allocator.free(r_s);
            self.rnd_img_required = std.mem.eql(u8, r_s, "1");
        }

        if (self.rsa_key == null or self.csrf_rand_code == null) {
            var psw_resp = self.portalRequest(allocator, "GET", "/public/psw_config?apiversion=1", null) catch null;
            if (psw_resp) |*pr| {
                defer pr.deinit(allocator);
                if (try extractXmlTag(allocator, pr.body, "CSRF_RAND_CODE")) |csrf| {
                    defer allocator.free(csrf);
                    if (csrf.len > 0) try setStr(allocator, &self.csrf_rand_code, csrf);
                }
                if (try extractXmlTag(allocator, pr.body, "RSA_ENCRYPT_KEY")) |k| {
                    defer allocator.free(k);
                    if (k.len > 0) try setStr(allocator, &self.rsa_key, k);
                }
                if (try extractXmlTag(allocator, pr.body, "RSA_ENCRYPT_EXP")) |exp_s| {
                    defer allocator.free(exp_s);
                    if (std.fmt.parseInt(u64, exp_s, 10)) |v| {
                        if (v > 0) self.rsa_exp = v;
                    } else |_| {}
                }
                if (try extractXmlTag(allocator, pr.body, "USE_RAND_CODE")) |r_s| {
                    defer allocator.free(r_s);
                    if (std.mem.eql(u8, r_s, "1")) self.rnd_img_required = true;
                }
            }
        }
    }

    fn ecAgentCallRaw(
        self: *const EasyConnectReal,
        allocator: std.mem.Allocator,
        port: u16,
        op: []const u8,
        args: []const []const u8,
        timeout_ms: i32,
    ) ![]u8 {
        var url_buf: std.ArrayList(u8) = .empty;
        defer url_buf.deinit(allocator);

        const op_enc = try tls_http.urlEncode(allocator, op);
        defer allocator.free(op_enc);
        const head = try std.fmt.allocPrint(allocator, "https://127.0.0.1:{d}/ECAgent/?op={s}", .{ port, op_enc });
        defer allocator.free(head);
        try url_buf.appendSlice(allocator, head);

        for (args, 0..) |arg, idx| {
            const arg_enc = try tls_http.urlEncode(allocator, arg);
            defer allocator.free(arg_enc);
            const kv = try std.fmt.allocPrint(allocator, "&arg{d}={s}", .{ idx + 1, arg_enc });
            defer allocator.free(kv);
            try url_buf.appendSlice(allocator, kv);
        }

        const tok_enc = try tls_http.urlEncode(allocator, self.ec_token orelse "");
        defer allocator.free(tok_enc);
        const tail = try std.fmt.allocPrint(allocator, "&type=EC&token={s}&callBack=cb1", .{tok_enc});
        defer allocator.free(tail);
        try url_buf.appendSlice(allocator, tail);

        var resp = try tls_http.request(allocator, &self.tls, .{
            .method = "GET",
            .url = url_buf.items,
            .timeout_ms = timeout_ms,
        });
        defer resp.deinit(allocator);
        return try unwrapJsonp(allocator, resp.body);
    }

    fn ecAgentParseResult(
        self: *const EasyConnectReal,
        allocator: std.mem.Allocator,
        port: u16,
        op: []const u8,
        args: []const []const u8,
        timeout_ms: i32,
    ) !std.json.Parsed(EcAgentResp) {
        const json_str = try self.ecAgentCallRaw(allocator, port, op, args, timeout_ms);
        defer allocator.free(json_str);
        return try std.json.parseFromSlice(EcAgentResp, allocator, json_str, .{
            .ignore_unknown_fields = true,
            .allocate = .alloc_always,
        });
    }

    fn detectEcAgent(self: *EasyConnectReal, allocator: std.mem.Allocator) !u16 {
        if (self.detected_ec_port) |p| {
            if (self.probeEcAgentPort(allocator, p)) return p;
            self.detected_ec_port = null;
        }
        if (self.configured_ec_port > 0) {
            if (self.probeEcAgentPort(allocator, self.configured_ec_port)) {
                self.detected_ec_port = self.configured_ec_port;
                return self.configured_ec_port;
            }
        }
        var n: u16 = 0;
        while (n <= 8) : (n += 1) {
            const port = DEFAULT_ECAGENT_PORT + n * 11;
            if (port == self.configured_ec_port) continue;
            if (self.probeEcAgentPort(allocator, port)) {
                self.detected_ec_port = port;
                return port;
            }
        }
        return error.EcAgentNotRunning;
    }

    fn probeEcAgentPort(self: *const EasyConnectReal, allocator: std.mem.Allocator, port: u16) bool {
        var parsed = self.ecAgentParseResult(allocator, port, "DetectECAgent", &.{}, 1_500) catch return false;
        defer parsed.deinit();
        return parsed.value.result != null;
    }

    fn activateTunnel(self: *EasyConnectReal, allocator: std.mem.Allocator) !void {
        const twf = self.twf_id orelse return error.MissingTwfId;
        const host = self.server_host orelse return error.MissingServerUrl;
        const srv_url = self.server_url orelse return error.MissingServerUrl;

        const port = try self.detectEcAgent(allocator);
        const host_port = try std.fmt.allocPrint(allocator, "{s} {d}", .{ host, self.server_port });
        defer allocator.free(host_port);

        {
            var init_res = try self.ecAgentParseResult(allocator, port, "InitEcAgent", &.{host_port}, 10_000);
            defer init_res.deinit();
            const rc = jsonValueAsInt(init_res.value.result) orelse 0;
            if (rc != 1) return error.EcAgentInitFailed;
        }

        const ec_key = blk: {
            var key_res = try self.ecAgentParseResult(allocator, port, "GetEncryptKey", &.{}, 10_000);
            defer key_res.deinit();
            const k = jsonValueAsString(key_res.value.result) orelse return error.EcAgentGetKeyFailed;
            if (k.len < 64) return error.EcAgentGetKeyFailed;
            break :blk try allocator.dupe(u8, k);
        };
        defer allocator.free(ec_key);

        const enc_twfid = try rsaEncryptHex(allocator, ec_key, 65537, twf);
        defer allocator.free(enc_twfid);

        const cmd_twfid = try std.fmt.allocPrint(allocator, "SET TWFID {s}", .{enc_twfid});
        defer allocator.free(cmd_twfid);
        try self.ecAgentExpectOk(allocator, port, "DoConfigure", &.{cmd_twfid});

        const cmd_serv = try std.fmt.allocPrint(allocator, "SET SERVADDR {s}", .{host_port});
        defer allocator.free(cmd_serv);
        try self.ecAgentExpectOk(allocator, port, "DoConfigure", &.{cmd_serv});

        const cmd_loginaddr = try std.fmt.allocPrint(allocator, "SET LOGINADDR {s}", .{srv_url});
        defer allocator.free(cmd_loginaddr);
        try self.ecAgentExpectOk(allocator, port, "DoConfigure", &.{cmd_loginaddr});

        try self.ecAgentExpectOk(allocator, port, "GetConfig", &.{"1"});
        try self.ecAgentExpectOk(allocator, port, "GetConfig", &.{"2"});
        try self.ecAgentExpectOk(allocator, port, "DoXmlConfigure", &.{"1"});
        try self.ecAgentExpectOk(allocator, port, "DoXmlConfigure", &.{"2"});
        try self.ecAgentExpectOk(allocator, port, "StartService", &.{});
        self.tunnel_started = true;

        // Poll service state until tunnel/TCP services leave starting state (17/25).
        var attempt: usize = 0;
        while (attempt < 15) : (attempt += 1) {
            var q_res = self.ecAgentParseResult(allocator, port, "DoQueryService", &.{"QUERY QSTATE ALLSERVICES"}, 10_000) catch {
                c_api.sleepMs(500);
                continue;
            };
            defer q_res.deinit();

            const base_v = jsonValueAsInt(jsonObjectField(q_res.value.data, "base")) orelse
                jsonValueAsInt(jsonObjectField(q_res.value.data, "allService")) orelse 0;
            const l3_v = jsonValueAsInt(jsonObjectField(q_res.value.data, "l3vpn")) orelse 0;
            const tcp_v = jsonValueAsInt(jsonObjectField(q_res.value.data, "tcp")) orelse 0;

            if (base_v == 2 or base_v == 19 or l3_v == 19) {
                return error.EcAgentServiceStartFailed;
            }
            if (isServiceReady(l3_v) or isServiceReady(tcp_v)) {
                self.connected = true;
                self.user_status = 2;
                self.tunnel_status = 2;
                return;
            }
            c_api.sleepMs(500);
        }

        // Fall back to LOGINSTATUS check before failing.
        const st = try self.queryStatus(allocator);
        if (st.connected) return;
        return error.EcAgentServiceTimeout;
    }

    fn ecAgentExpectOk(
        self: *const EasyConnectReal,
        allocator: std.mem.Allocator,
        port: u16,
        op: []const u8,
        args: []const []const u8,
    ) !void {
        var parsed = try self.ecAgentParseResult(allocator, port, op, args, 10_000);
        defer parsed.deinit();
        const rc = jsonValueAsInt(parsed.value.result) orelse 0;
        if (rc != 1) return error.EcAgentCommandFailed;
    }

    fn loginByPwd(
        self: *EasyConnectReal,
        allocator: std.mem.Allocator,
        server: []const u8,
        username: []const u8,
        password: []const u8,
    ) !sdk_mod.LoginResult {
        if (username.len == 0 or password.len == 0) {
            return .{
                .rc = 20004,
                .next_auth = .password,
                .error_message = try allocator.dupe(u8, "username or password empty"),
            };
        }

        const need_init = self.server_url == null or
            self.twf_id == null or
            (server.len > 0 and !std.mem.eql(u8, self.server_url.?, server));
        if (need_init) {
            self.portalInit(allocator, server) catch |err| {
                return .{
                    .rc = 30001,
                    .next_auth = .password,
                    .error_message = try std.fmt.allocPrint(allocator, "portal init failed: {s}", .{@errorName(err)}),
                };
            };
        }

        if (self.rnd_img_required and self.pending_rand_code == null) {
            return .{
                .rc = 20041,
                .next_auth = .captcha,
                .error_message = try allocator.dupe(u8, "graphic captcha required"),
            };
        }

        const csrf = self.csrf_rand_code orelse "";
        const enc_pw = if (self.rsa_key) |mod_hex| blk: {
            if (csrf.len > 0) {
                const plain_with_csrf = try std.fmt.allocPrint(allocator, "{s}_{s}", .{ password, csrf });
                defer {
                    @memset(plain_with_csrf, 0);
                    allocator.free(plain_with_csrf);
                }
                break :blk try rsaEncryptHex(allocator, mod_hex, self.rsa_exp, plain_with_csrf);
            }
            break :blk try allocator.dupe(u8, password);
        } else try allocator.dupe(u8, password);
        defer {
            @memset(enc_pw, 0);
            allocator.free(enc_pw);
        }

        const rand_code = self.pending_rand_code orelse "";
        defer clearStr(allocator, &self.pending_rand_code);

        const csrf_enc = try tls_http.urlEncode(allocator, csrf);
        defer allocator.free(csrf_enc);
        const user_enc = try tls_http.urlEncode(allocator, username);
        defer allocator.free(user_enc);
        const pw_enc = try tls_http.urlEncode(allocator, enc_pw);
        defer allocator.free(pw_enc);
        const rand_enc = try tls_http.urlEncode(allocator, rand_code);
        defer allocator.free(rand_enc);

        const body = try std.fmt.allocPrint(
            allocator,
            "mitm_result=&svpn_req_randcode={s}&svpn_name={s}&svpn_password={s}&svpn_rand_code={s}",
            .{ csrf_enc, user_enc, pw_enc, rand_enc },
        );
        defer allocator.free(body);

        var resp = try self.portalRequest(allocator, "POST", "/por/login_psw.csp?anti_replay=1&encrypt=1&apiversion=1", body);
        defer resp.deinit(allocator);

        return try self.handleAuthXml(allocator, resp.body);
    }

    fn fetchCaptcha(self: *EasyConnectReal, allocator: std.mem.Allocator, server: []const u8) !sdk_mod.CaptchaFetchResult {
        if (self.twf_id == null and server.len > 0) {
            self.portalInit(allocator, server) catch {};
        }

        const path = try std.fmt.allocPrint(allocator, "/por/rand_code.csp?rnd={d}&apiversion=1", .{c_api.unixTimestamp()});
        defer allocator.free(path);

        var resp = self.portalRequest(allocator, "GET", path, null) catch |err| {
            return .{
                .rc = 30001,
                .mime = try allocator.dupe(u8, ""),
                .image_data = try allocator.dupe(u8, ""),
                .error_message = try std.fmt.allocPrint(allocator, "captcha request failed: {s}", .{@errorName(err)}),
            };
        };
        defer resp.deinit(allocator);

        if (resp.status >= 400 or resp.body.len == 0) {
            return .{
                .rc = @intCast(resp.status),
                .mime = try allocator.dupe(u8, ""),
                .image_data = try allocator.dupe(u8, ""),
                .error_message = try std.fmt.allocPrint(allocator, "captcha HTTP {d}", .{resp.status}),
            };
        }

        const mime = detectImageMime(resp.content_type, resp.body);
        const enc_len = std.base64.standard.Encoder.calcSize(resp.body.len);
        const b64 = try allocator.alloc(u8, enc_len);
        _ = std.base64.standard.Encoder.encode(b64, resp.body);

        return .{
            .rc = 0,
            .mime = try allocator.dupe(u8, mime),
            .image_data = b64,
        };
    }

    fn checkCaptcha(self: *EasyConnectReal, allocator: std.mem.Allocator, code: []const u8) !sdk_mod.LoginResult {
        if (code.len == 0) {
            return .{
                .rc = 20023,
                .next_auth = .captcha,
                .error_message = try allocator.dupe(u8, "captcha code cannot be empty"),
            };
        }
        try setStr(allocator, &self.pending_rand_code, code);
        return .{
            .rc = 0,
            .next_auth = .password,
            .ticket_or_data = try allocator.dupe(u8, "captcha buffered for password login"),
        };
    }

    fn fetchSms(self: *EasyConnectReal, allocator: std.mem.Allocator) !sdk_mod.SmsFetchResult {
        var phone_hint: ?[]u8 = null;
        errdefer if (phone_hint) |p| allocator.free(p);

        var cfg_resp = self.portalRequest(allocator, "POST", "/por/login_sms.csp?apiversion=1", "") catch null;
        if (cfg_resp) |*cr| {
            defer cr.deinit(allocator);
            if (try extractXmlTag(allocator, cr.body, "USER_PHONE")) |p| {
                if (p.len > 0) {
                    try setStr(allocator, &self.sms_phone_hint, p);
                    phone_hint = p;
                } else {
                    allocator.free(p);
                }
            }
        }

        var send_resp = try self.portalRequest(allocator, "POST", "/por/post_sms.csp?apiversion=1", "phone_number=&phone_index=0");
        defer send_resp.deinit(allocator);

        const code_str = try extractXmlTag(allocator, send_resp.body, "ErrorCode");
        defer if (code_str) |s| allocator.free(s);
        const ec_code = if (code_str) |s| std.fmt.parseInt(i32, s, 10) catch 0 else 0;

        var cooldown: i32 = 60;
        if (try extractXmlTag(allocator, send_resp.body, "SmsSendInterval")) |s| {
            defer allocator.free(s);
            cooldown = std.fmt.parseInt(i32, s, 10) catch 60;
        } else if (try extractXmlTag(allocator, send_resp.body, "SmsIsStillValid")) |s| {
            defer allocator.free(s);
            cooldown = std.fmt.parseInt(i32, s, 10) catch 60;
        }

        if (ec_code != 1) {
            return .{
                .rc = if (ec_code == 0) 20011 else ec_code,
                .countdown = cooldown,
                .phone_hint = phone_hint,
                .error_message = try mapEcErrorMessage(allocator, ec_code, send_resp.body),
            };
        }

        return .{
            .rc = 0,
            .countdown = cooldown,
            .phone_hint = phone_hint,
        };
    }

    fn loginBySms(self: *EasyConnectReal, allocator: std.mem.Allocator, code: []const u8) !sdk_mod.LoginResult {
        const enc = try tls_http.urlEncode(allocator, code);
        defer allocator.free(enc);
        const body = try std.fmt.allocPrint(allocator, "svpn_inputsms={s}", .{enc});
        defer allocator.free(body);

        var resp = try self.portalRequest(allocator, "POST", "/por/login_sms1.csp?apiversion=1", body);
        defer resp.deinit(allocator);
        return try self.handleAuthXml(allocator, resp.body);
    }

    fn loginByTotp(self: *EasyConnectReal, allocator: std.mem.Allocator, token: []const u8) !sdk_mod.LoginResult {
        const tok_enc = try tls_http.urlEncode(allocator, token);
        defer allocator.free(tok_enc);

        if (self.totp_v2) {
            const twf_enc = try tls_http.urlEncode(allocator, self.twf_id orelse "0");
            defer allocator.free(twf_enc);
            const body = try std.fmt.allocPrint(allocator, "twfid={s}&svpn_inputtoken={s}", .{ twf_enc, tok_enc });
            defer allocator.free(body);
            var resp = try self.portalRequest(allocator, "POST", "/auth/token?apiversion=1", body);
            defer resp.deinit(allocator);
            return try self.handleAuthXml(allocator, resp.body);
        }

        const body = try std.fmt.allocPrint(allocator, "svpn_inputtoken={s}", .{tok_enc});
        defer allocator.free(body);
        var resp = try self.portalRequest(allocator, "POST", "/por/login_token.csp?apiversion=1", body);
        defer resp.deinit(allocator);
        return try self.handleAuthXml(allocator, resp.body);
    }

    fn loginByRadius(self: *EasyConnectReal, allocator: std.mem.Allocator, token: []const u8) !sdk_mod.LoginResult {
        const tok_enc = try tls_http.urlEncode(allocator, token);
        defer allocator.free(tok_enc);
        const body = try std.fmt.allocPrint(allocator, "svpn_inputradius={s}", .{tok_enc});
        defer allocator.free(body);

        var resp = try self.portalRequest(allocator, "POST", "/por/login_radius.csp?apiversion=1", body);
        defer resp.deinit(allocator);
        return try self.handleAuthXml(allocator, resp.body);
    }

    fn completeHidAuth(self: *EasyConnectReal, allocator: std.mem.Allocator, depth: u8) anyerror!sdk_mod.LoginResult {
        const host = self.server_host orelse return error.MissingServerUrl;
        const port = self.detectEcAgent(allocator) catch |err| {
            return .{
                .rc = 20013,
                .next_auth = .password,
                .error_message = try std.fmt.allocPrint(
                    allocator,
                    "auth/hid requires local EasyConnect ECAgent ({s})",
                    .{@errorName(err)},
                ),
            };
        };

        const host_port = try std.fmt.allocPrint(allocator, "{s} {d}", .{ host, self.server_port });
        defer allocator.free(host_port);

        {
            var init_res = try self.ecAgentParseResult(allocator, port, "InitEcAgent", &.{host_port}, 10_000);
            defer init_res.deinit();
            const rc = jsonValueAsInt(init_res.value.result) orelse 0;
            if (rc != 1) {
                const msg = init_res.value.debug orelse init_res.value.message orelse "unknown";
                return .{
                    .rc = 20013,
                    .next_auth = .password,
                    .error_message = try std.fmt.allocPrint(
                        allocator,
                        "auth/hid InitEcAgent failed (result={d}, {s})",
                        .{ rc, msg },
                    ),
                };
            }
        }

        var hid_info: ?HardIdInfo = null;
        defer if (hid_info) |*hi| hi.deinit(allocator);

        var last_hid_rc: i64 = 0;
        var attempt: usize = 0;
        while (attempt < 3) : (attempt += 1) {
            var q_res = self.ecAgentParseResult(allocator, port, "DoQueryService", &.{"QUERY GETHARDID"}, 15_000) catch {
                c_api.sleepMs(500);
                continue;
            };
            defer q_res.deinit();
            last_hid_rc = jsonValueAsInt(q_res.value.result) orelse 0;
            if (last_hid_rc == 1) {
                var parsed_hid = try parseHardIdData(allocator, q_res.value.data);
                if (parsed_hid.hid.len > 0) {
                    hid_info = parsed_hid;
                    break;
                }
                parsed_hid.deinit(allocator);
            }
            c_api.sleepMs(500);
        }

        if (hid_info == null) {
            return .{
                .rc = 20013,
                .next_auth = .password,
                .error_message = try std.fmt.allocPrint(
                    allocator,
                    "auth/hid QUERY GETHARDID failed (result={d})",
                    .{last_hid_rc},
                ),
            };
        }

        var all_hid: ?[]u8 = null;
        defer if (all_hid) |a| allocator.free(a);
        if (self.ecAgentParseResult(allocator, port, "DoQueryService", &.{"QUERY GETALLHARDID"}, 10_000)) |raw_all| {
            var all_res = raw_all;
            defer all_res.deinit();
            if ((jsonValueAsInt(all_res.value.result) orelse 0) == 1) {
                const id_val = jsonValueAsString(all_res.value.data) orelse
                    jsonValueAsString(jsonObjectField(all_res.value.data, "id"));
                if (id_val) |s| {
                    if (s.len > 0) all_hid = try allocator.dupe(u8, s);
                }
            }
        } else |_| {}

        var hid_type: i32 = 2;
        if (self.portalRequest(allocator, "GET", "/por/hardid.csp?manual_submit=1&apiversion=1", null)) |raw_cfg| {
            var cfg_resp = raw_cfg;
            defer cfg_resp.deinit(allocator);
            if (try extractXmlTag(allocator, cfg_resp.body, "Result")) |r_str| {
                defer allocator.free(r_str);
                hid_type = std.fmt.parseInt(i32, r_str, 10) catch 2;
            }
        } else |_| {}

        const hi = &hid_info.?;
        const hid_payload = all_hid orelse hi.hid;
        const hid_enc = try tls_http.urlEncode(allocator, hid_payload);
        defer allocator.free(hid_enc);
        const host_enc = try tls_http.urlEncode(allocator, hi.host_name);
        defer allocator.free(host_enc);
        const mac_enc = try tls_http.urlEncode(allocator, hi.mac_address);
        defer allocator.free(mac_enc);

        if (hid_type == 1) {
            const body = try std.fmt.allocPrint(
                allocator,
                "hid={s}&hostname={s}&macaddress={s}",
                .{ hid_enc, host_enc, mac_enc },
            );
            defer allocator.free(body);
            var resp = try self.portalRequest(allocator, "POST", "/por/submithid.csp?apiversion=1", body);
            defer resp.deinit(allocator);
            return try self.handleAuthXmlInner(allocator, resp.body, depth + 1);
        }

        const body = try std.fmt.allocPrint(
            allocator,
            "hid={s}&hostname={s}&macaddress={s}&ignore=0",
            .{ hid_enc, host_enc, mac_enc },
        );
        defer allocator.free(body);
        var resp = try self.portalRequest(allocator, "POST", "/por/login_hid.csp?manual_submit=1&apiversion=1", body);
        defer resp.deinit(allocator);
        return try self.handleAuthXmlInner(allocator, resp.body, depth + 1);
    }

    fn handleAuthXml(self: *EasyConnectReal, allocator: std.mem.Allocator, xml: []const u8) !sdk_mod.LoginResult {
        return try self.handleAuthXmlInner(allocator, xml, 0);
    }

    fn handleAuthXmlInner(self: *EasyConnectReal, allocator: std.mem.Allocator, xml: []const u8, depth: u8) anyerror!sdk_mod.LoginResult {
        if (try extractXmlTag(allocator, xml, "TwfID")) |twf| {
            defer allocator.free(twf);
            if (twf.len > 0) try self.setTwfId(allocator, twf);
        }
        if (try extractXmlTag(allocator, xml, "CSRF_RAND_CODE")) |csrf| {
            defer allocator.free(csrf);
            if (csrf.len > 0) try setStr(allocator, &self.csrf_rand_code, csrf);
        }

        const code_str = try extractXmlTag(allocator, xml, "ErrorCode");
        defer if (code_str) |s| allocator.free(s);
        const err_code: i32 = if (code_str) |s| std.fmt.parseInt(i32, s, 10) catch 0 else 0;

        if (err_code == 20023 or err_code == 20041 or err_code == 20043 or err_code == 20053) {
            self.rnd_img_required = true;
            return .{
                .rc = err_code,
                .next_auth = .captcha,
                .error_message = try mapEcErrorMessage(allocator, err_code, xml),
            };
        }

        if (err_code == 1 or err_code == 20021 or err_code == 2) {
            const next_svc = try extractXmlTag(allocator, xml, "NextService");
            defer if (next_svc) |s| allocator.free(s);
            const next_sub = try extractXmlTag(allocator, xml, "NextServiceSubType");
            defer if (next_sub) |s| allocator.free(s);

            if (next_svc) |ns| {
                if (ns.len > 0) {
                    if (std.mem.indexOf(u8, ns, "hid") != null) {
                        if (depth >= 2) {
                            return .{
                                .rc = 20013,
                                .next_auth = .unsupported,
                                .error_message = try allocator.dupe(u8, "EasyConnect auth/hid loop detected"),
                            };
                        }
                        return try self.completeHidAuth(allocator, depth);
                    }
                    if (std.mem.indexOf(u8, ns, "sms") != null) {
                        var phone = try extractXmlTag(allocator, xml, "Phone");
                        if (phone == null) phone = try extractXmlTag(allocator, xml, "CurPhone");
                        if (phone) |p| {
                            if (p.len > 0) try setStr(allocator, &self.sms_phone_hint, p);
                        }
                        return .{
                            .rc = 0,
                            .next_auth = .sms,
                            .phone_hint = phone,
                            .error_message = try allocator.dupe(u8, "SMS verification required"),
                        };
                    }
                    if (std.mem.indexOf(u8, ns, "token") != null) {
                        self.totp_v2 = if (next_sub) |sub| std.mem.eql(u8, sub, "totp") else false;
                        return .{
                            .rc = 0,
                            .next_auth = .totp,
                            .error_message = try allocator.dupe(u8, "TOTP / token verification required"),
                        };
                    }
                    if (std.mem.indexOf(u8, ns, "challenge") != null or std.mem.indexOf(u8, ns, "radius") != null) {
                        var msg = try extractXmlTag(allocator, xml, "ChallengeMsg");
                        if (msg == null) msg = try extractXmlTag(allocator, xml, "Note");
                        return .{
                            .rc = 0,
                            .next_auth = .radius,
                            .error_message = msg orelse try allocator.dupe(u8, "Radius challenge required"),
                        };
                    }
                    return .{
                        .rc = 0,
                        .next_auth = .unsupported,
                        .error_message = try std.fmt.allocPrint(allocator, "unsupported EasyConnect auth step: {s}", .{ns}),
                    };
                }
            }

            // Auth succeeded with no NextService: hand off TWFID to ECAgent to bring up tunnel.
            self.activateTunnel(allocator) catch |err| {
                return .{
                    .rc = 30009,
                    .next_auth = .password,
                    .error_message = try std.fmt.allocPrint(
                        allocator,
                        "portal auth succeeded, but ECAgent tunnel activation failed: {s}",
                        .{@errorName(err)},
                    ),
                };
            };

            return .{
                .rc = 0,
                .next_auth = .ok,
                .ticket_or_data = if (self.twf_id) |t| try allocator.dupe(u8, t) else null,
            };
        }

        return .{
            .rc = if (err_code == 0) 30004 else err_code,
            .next_auth = .password,
            .error_message = try mapEcErrorMessage(allocator, err_code, xml),
        };
    }

    fn queryStatus(self: *EasyConnectReal, allocator: std.mem.Allocator) !sdk_mod.StatusSnapshot {
        if (!self.tunnel_started) {
            return .{
                .sdk_code = 0,
                .user_status = self.user_status,
                .tunnel_status = self.tunnel_status,
                .connected = self.connected,
            };
        }
        const port = self.detected_ec_port orelse blk: {
            if (self.twf_id == null) {
                return .{
                    .sdk_code = 0,
                    .user_status = 0,
                    .tunnel_status = 0,
                    .connected = false,
                };
            }
            break :blk self.detectEcAgent(allocator) catch {
                return .{
                    .sdk_code = 0,
                    .user_status = 0,
                    .tunnel_status = 0,
                    .connected = false,
                };
            };
        };

        var parsed = self.ecAgentParseResult(allocator, port, "DoQueryService", &.{"QUERY LOGINSTATUS"}, 10_000) catch {
            self.connected = false;
            self.user_status = 0;
            self.tunnel_status = 0;
            return .{ .sdk_code = -1 };
        };
        defer parsed.deinit();

        const res_code = jsonValueAsInt(parsed.value.result) orelse 0;
        if (res_code != 1) {
            self.connected = false;
            self.user_status = 0;
            self.tunnel_status = 0;
            return .{ .sdk_code = @intCast(res_code) };
        }

        const st = jsonValueAsInt(jsonObjectField(parsed.value.data, "status")) orelse 0;
        switch (st) {
            1 => {
                self.connected = true;
                self.user_status = 2;
                self.tunnel_status = 2;
            },
            2 => {
                self.connected = false;
                self.user_status = 1;
                self.tunnel_status = 1;
            },
            4 => {
                if (self.ecAgentParseResult(allocator, port, "DoQueryService", &.{"QUERY QSESSIONID"}, 10_000)) |q_raw| {
                    var q = q_raw;
                    defer q.deinit();
                    if (jsonValueAsString(jsonObjectField(q.value.data, "sessionID"))) |sid| {
                        self.setTwfId(allocator, sid) catch {};
                    }
                } else |_| {}
            },
            else => {
                self.connected = false;
                self.user_status = 0;
                self.tunnel_status = 0;
            },
        }
        return .{
            .sdk_code = 0,
            .user_status = self.user_status,
            .tunnel_status = self.tunnel_status,
            .connected = self.connected,
        };
    }

    fn keepalive(self: *EasyConnectReal, allocator: std.mem.Allocator) !bool {
        if (!self.connected or self.server_url == null or self.twf_id == null) {
            return false;
        }
        var resp = try self.portalRequest(allocator, "GET", "/por/timequery.csp?apiversion=1", null);
        defer resp.deinit(allocator);

        const active = try isTimeQuerySessionActive(allocator, resp.body);
        if (!active) {
            self.connected = false;
            self.user_status = 0;
            self.tunnel_status = 0;
            return false;
        }
        return true;
    }

    fn logout(self: *EasyConnectReal, allocator: std.mem.Allocator) i32 {
        if (self.detected_ec_port) |port| {
            var res = self.ecAgentParseResult(allocator, port, "Logout", &.{}, 5_000) catch null;
            if (res) |*r| r.deinit();
        }
        if (self.server_url != null and self.twf_id != null) {
            var resp = self.portalRequest(allocator, "POST", "/por/logout.csp?apiversion=1", "") catch null;
            if (resp) |*r| r.deinit(allocator);
        }
        self.connected = false;
        self.user_status = 0;
        self.tunnel_status = 0;
        self.rnd_img_required = false;
        self.totp_v2 = false;
        self.tunnel_started = false;
        clearStr(allocator, &self.twf_id);
        clearStr(allocator, &self.ec_token);
        clearStr(allocator, &self.csrf_rand_code);
        clearStr(allocator, &self.pending_rand_code);
        clearStr(allocator, &self.sms_phone_hint);
        return 0;
    }
};

pub fn isTimeQuerySessionActive(allocator: std.mem.Allocator, body: []const u8) !bool {
    if (try extractXmlTag(allocator, body, "ErrorCode")) |code_str| {
        defer allocator.free(code_str);
        const code = std.fmt.parseInt(i32, code_str, 10) catch 0;
        if (code == 20014 or code == 20026) {
            return false;
        }
    }
    if (std.mem.indexOf(u8, body, "logout=done") != null) {
        return false;
    }
    return true;
}

const HardIdInfo = struct {
    hid: []u8,
    mac_address: []u8,
    host_name: []u8,

    fn deinit(self: *HardIdInfo, allocator: std.mem.Allocator) void {
        allocator.free(self.hid);
        allocator.free(self.mac_address);
        allocator.free(self.host_name);
    }
};

fn parseHardIdData(allocator: std.mem.Allocator, data_val: ?std.json.Value) !HardIdInfo {
    const empty = HardIdInfo{
        .hid = try allocator.dupe(u8, ""),
        .mac_address = try allocator.dupe(u8, ""),
        .host_name = try allocator.dupe(u8, ""),
    };
    const v = data_val orelse return empty;
    switch (v) {
        .string => |s| {
            allocator.free(empty.hid);
            allocator.free(empty.mac_address);
            allocator.free(empty.host_name);
            var it = std.mem.splitScalar(u8, s, '|');
            const hid = it.next() orelse "";
            const mac = it.next() orelse "";
            const host = it.next() orelse "";
            return .{
                .hid = try allocator.dupe(u8, hid),
                .mac_address = try allocator.dupe(u8, mac),
                .host_name = try allocator.dupe(u8, host),
            };
        },
        .object => |obj| {
            allocator.free(empty.hid);
            allocator.free(empty.mac_address);
            allocator.free(empty.host_name);
            const hid = jsonValueAsString(obj.get("hid")) orelse "";
            const mac = jsonValueAsString(obj.get("macAddress")) orelse
                jsonValueAsString(obj.get("macaddress")) orelse "";
            const host = jsonValueAsString(obj.get("hostName")) orelse
                jsonValueAsString(obj.get("hostname")) orelse "";
            return .{
                .hid = try allocator.dupe(u8, hid),
                .mac_address = try allocator.dupe(u8, mac),
                .host_name = try allocator.dupe(u8, host),
            };
        },
        else => return empty,
    }
}

fn isServiceReady(code: i64) bool {
    return code == 18 or code == 20 or code == 42 or code == 43;
}

fn detectImageMime(content_type: ?[]const u8, body: []const u8) []const u8 {
    if (content_type) |ct| {
        if (std.ascii.findIgnoreCase(ct, "image/png") != null) return "image/png";
        if (std.ascii.findIgnoreCase(ct, "image/jpeg") != null or std.ascii.findIgnoreCase(ct, "image/jpg") != null) return "image/jpeg";
        if (std.ascii.findIgnoreCase(ct, "image/gif") != null) return "image/gif";
        if (std.ascii.findIgnoreCase(ct, "image/bmp") != null) return "image/bmp";
    }
    if (body.len >= 4 and body[0] == 0x89 and body[1] == 'P' and body[2] == 'N' and body[3] == 'G') return "image/png";
    if (body.len >= 3 and body[0] == 0xFF and body[1] == 0xD8 and body[2] == 0xFF) return "image/jpeg";
    if (body.len >= 3 and body[0] == 'G' and body[1] == 'I' and body[2] == 'F') return "image/gif";
    return "image/png";
}

fn mapEcErrorMessage(allocator: std.mem.Allocator, code: i32, xml: []const u8) ![]u8 {
    for ([_][]const u8{ "ErrorMsg", "Message", "Note" }) |tag| {
        if (try extractXmlTag(allocator, xml, tag)) |m| {
            if (m.len > 0) return m;
            allocator.free(m);
        }
    }
    const text: []const u8 = switch (code) {
        20004, 20009 => "invalid username or password",
        20011 => "failed to send SMS verification code",
        20012 => "invalid SMS verification code",
        20013, 20046, 20056 => "hardware ID verification required or failed",
        20014, 20026 => "session expired or timed out",
        20020, 20042 => "account locked due to too many failed attempts",
        20023, 20068 => "invalid or expired graphic captcha",
        20030 => "radius challenge failed",
        20032, 20285 => "invalid dynamic TOTP token",
        20041, 20043, 20053 => "graphic captcha required",
        else => "",
    };
    if (text.len > 0) {
        return try std.fmt.allocPrint(allocator, "{s} (code {d})", .{ text, code });
    }
    return try std.fmt.allocPrint(allocator, "EasyConnect auth error (code {d})", .{code});
}

const MockScenario = enum {
    direct,
    sms,
    captcha_then_sms,
    totp,
    radius,
    unsupported,
};

const EasyConnectMock = struct {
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

    fn deinit(self: *EasyConnectMock, allocator: std.mem.Allocator) void {
        if (self.initialized_server) |s| {
            allocator.free(s);
            self.initialized_server = null;
        }
    }
};

pub const EasyConnect = union(enum) {
    real: EasyConnectReal,
    mock: EasyConnectMock,

    pub fn initReal(ecagent_port: u16) !EasyConnect {
        return .{ .real = try EasyConnectReal.init(ecagent_port) };
    }

    pub fn initMock() EasyConnect {
        return .{ .mock = .{} };
    }

    pub fn deinit(self: *EasyConnect, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .real => |*r| r.deinit(allocator),
            .mock => |*m| m.deinit(allocator),
        }
    }

    pub fn isMock(self: *const EasyConnect) bool {
        return self.* == .mock;
    }

    pub fn version(self: *const EasyConnect, allocator: std.mem.Allocator) ![]u8 {
        return switch (self.*) {
            .real => try allocator.dupe(u8, "ecagent-https-54530"),
            .mock => try allocator.dupe(u8, "mock-easyconnect-ecagent"),
        };
    }

    pub fn queryStatus(self: *EasyConnect, allocator: std.mem.Allocator, server: []const u8) !sdk_mod.StatusSnapshot {
        switch (self.*) {
            .real => |*r| return try r.queryStatus(allocator),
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

    pub fn loginByPwd(
        self: *EasyConnect,
        allocator: std.mem.Allocator,
        server: []const u8,
        username: []const u8,
        password: []const u8,
        skip_secondary: bool,
    ) !sdk_mod.LoginResult {
        _ = skip_secondary;
        switch (self.*) {
            .real => |*r| return try r.loginByPwd(allocator, server, username, password),
            .mock => |*m| {
                if (username.len == 0 or password.len == 0) {
                    return .{
                        .rc = 20004,
                        .next_auth = .password,
                        .error_message = try allocator.dupe(u8, "username or password empty"),
                    };
                }
                if (m.initialized_server) |old| allocator.free(old);
                m.initialized_server = try allocator.dupe(u8, server);
                m.scenario = EasyConnectMock.detectScenario(username);
                m.connected = false;
                m.user_status = 1;
                m.tunnel_status = 0;

                if (m.scenario == .captcha_then_sms and !m.captcha_solved) {
                    return .{
                        .rc = 20041,
                        .next_auth = .captcha,
                        .error_message = try allocator.dupe(u8, "EasyConnect rand_code captcha required"),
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
                            .ticket_or_data = try allocator.dupe(u8, "mock-ec-twfid-ok"),
                        };
                    },
                    .sms, .captcha_then_sms => return .{
                        .rc = 0,
                        .next_auth = .sms,
                        .phone_hint = try allocator.dupe(u8, "138****8899"),
                        .error_message = try allocator.dupe(u8, "SMS verification required"),
                    },
                    .totp => return .{
                        .rc = 0,
                        .next_auth = .totp,
                        .error_message = try allocator.dupe(u8, "6-digit TOTP code required"),
                    },
                    .radius => return .{
                        .rc = 0,
                        .next_auth = .radius,
                        .error_message = try allocator.dupe(u8, "Radius token required"),
                    },
                    .unsupported => return .{
                        .rc = 0,
                        .next_auth = .unsupported,
                        .error_message = try allocator.dupe(u8, "Interactive WeChat / Cert / HardID auth required"),
                    },
                }
            },
        }
    }

    pub fn fetchSms(self: *EasyConnect, allocator: std.mem.Allocator) !sdk_mod.SmsFetchResult {
        switch (self.*) {
            .real => |*r| return try r.fetchSms(allocator),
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

    pub fn loginBySms(self: *EasyConnect, allocator: std.mem.Allocator, code: []const u8) !sdk_mod.LoginResult {
        switch (self.*) {
            .real => |*r| return try r.loginBySms(allocator, code),
            .mock => |*m| {
                if (!std.mem.eql(u8, code, m.expected_sms)) {
                    return .{
                        .rc = 20012,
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
                    .ticket_or_data = try allocator.dupe(u8, "mock-ec-twfid-sms"),
                };
            },
        }
    }

    pub fn loginByTotp(self: *EasyConnect, allocator: std.mem.Allocator, token: []const u8) !sdk_mod.LoginResult {
        switch (self.*) {
            .real => |*r| return try r.loginByTotp(allocator, token),
            .mock => |*m| {
                if (!std.mem.eql(u8, token, m.expected_totp)) {
                    return .{
                        .rc = 20032,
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
                    .ticket_or_data = try allocator.dupe(u8, "mock-ec-twfid-totp"),
                };
            },
        }
    }

    pub fn loginByRadius(self: *EasyConnect, allocator: std.mem.Allocator, token: []const u8) !sdk_mod.LoginResult {
        switch (self.*) {
            .real => |*r| return try r.loginByRadius(allocator, token),
            .mock => |*m| {
                if (!std.mem.eql(u8, token, m.expected_radius)) {
                    return .{
                        .rc = 20030,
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
                    .ticket_or_data = try allocator.dupe(u8, "mock-ec-twfid-radius"),
                };
            },
        }
    }

    pub fn fetchCaptcha(self: *EasyConnect, allocator: std.mem.Allocator, server: []const u8) !sdk_mod.CaptchaFetchResult {
        switch (self.*) {
            .real => |*r| return try r.fetchCaptcha(allocator, server),
            .mock => |*m| {
                m.captcha_seq += 1;
                const svg = try std.fmt.allocPrint(
                    allocator,
                    "<svg xmlns='http://www.w3.org/2000/svg' width='140' height='46' viewBox='0 0 140 46'>" ++
                        "<rect width='140' height='46' rx='6' fill='#0f172a'/>" ++
                        "<text x='70' y='31' text-anchor='middle' font-family='monospace' font-size='24' font-weight='bold' letter-spacing='6' fill='#38bdf8'>{s}</text>" ++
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
                    .captcha_id = try std.fmt.allocPrint(allocator, "mock-ec-cap-{d}", .{m.captcha_seq}),
                };
            },
        }
    }

    pub fn checkCaptcha(self: *EasyConnect, allocator: std.mem.Allocator, code: []const u8) !sdk_mod.LoginResult {
        switch (self.*) {
            .real => |*r| return try r.checkCaptcha(allocator, code),
            .mock => |*m| {
                if (!std.mem.eql(u8, code, m.expected_captcha)) {
                    return .{
                        .rc = 20023,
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

    pub fn keepalive(self: *EasyConnect, allocator: std.mem.Allocator) !bool {
        return switch (self.*) {
            .real => |*r| try r.keepalive(allocator),
            .mock => |*m| m.connected,
        };
    }

    pub fn logout(self: *EasyConnect, allocator: std.mem.Allocator) i32 {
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

pub fn check(allocator: std.mem.Allocator, ecagent_port: u16) ![]u8 {
    var ec = try EasyConnectReal.init(ecagent_port);
    defer ec.deinit(allocator);

    const detected = ec.detectEcAgent(allocator) catch null;
    if (detected) |p| {
        return try std.fmt.allocPrint(allocator, "libssl=OK backend=easyconnect ecagent=OK port={d}", .{p});
    }
    return try std.fmt.allocPrint(allocator, "libssl=OK backend=easyconnect ecagent=not_listening(probed {d})", .{ecagent_port});
}

test "md5Hex matches standard and ecagent token salt" {
    const h1 = md5Hex("abc");
    try std.testing.expectEqualStrings("900150983cd24fb0d6963f7d28e17f72", &h1);

    const h2 = md5Hex("sid123" ++ EC_MD5_SALT);
    try std.testing.expectEqual(@as(usize, 32), h2.len);
}

test "rsaEncryptHex performs valid modular exponentiation with FixEncryptLength padding" {
    const alloc = std.testing.allocator;
    // 512-bit RSA modulus (64 bytes -> 128 hex chars)
    const mod_hex = "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809" ++
        "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f80b";
    const cipher = try rsaEncryptHex(alloc, mod_hex, 65537, "secret_csrf");
    defer alloc.free(cipher);

    try std.testing.expectEqual(@as(usize, 128), cipher.len);
    for (cipher) |ch| {
        try std.testing.expect((ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f'));
    }
}

test "extractXmlTag and unwrapJsonp" {
    const alloc = std.testing.allocator;
    const xml = "<Auth><ErrorCode>2</ErrorCode><NextService><![CDATA[auth/sms]]></NextService><Note>hi &amp; ok</Note></Auth>";

    const c = (try extractXmlTag(alloc, xml, "ErrorCode")).?;
    defer alloc.free(c);
    try std.testing.expectEqualStrings("2", c);

    const ns = (try extractXmlTag(alloc, xml, "NextService")).?;
    defer alloc.free(ns);
    try std.testing.expectEqualStrings("auth/sms", ns);

    const note = (try extractXmlTag(alloc, xml, "Note")).?;
    defer alloc.free(note);
    try std.testing.expectEqualStrings("hi & ok", note);

    const j = try unwrapJsonp(alloc, "cb1({\"type\":\"DetectECAgent\",\"result\":\"1\"});");
    defer alloc.free(j);
    try std.testing.expectEqualStrings("{\"type\":\"DetectECAgent\",\"result\":\"1\"}", j);
}

test "parseHardIdData handles pipe string and json object" {
    const alloc = std.testing.allocator;

    var p1 = try parseHardIdData(alloc, .{ .string = "HID123|00-11-22-33-44-55|myhost" });
    defer p1.deinit(alloc);
    try std.testing.expectEqualStrings("HID123", p1.hid);
    try std.testing.expectEqualStrings("00-11-22-33-44-55", p1.mac_address);
    try std.testing.expectEqualStrings("myhost", p1.host_name);

    const json_str = "{\"data\":{\"hid\":\"H2\",\"macAddress\":\"aa-bb\",\"hostName\":\"mac\"}}";
    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, json_str, .{});
    defer parsed.deinit();
    var p2 = try parseHardIdData(alloc, parsed.value.object.get("data"));
    defer p2.deinit(alloc);
    try std.testing.expectEqualStrings("H2", p2.hid);
    try std.testing.expectEqualStrings("aa-bb", p2.mac_address);
    try std.testing.expectEqualStrings("mac", p2.host_name);
}

test "mapEcErrorMessage falls back to Message and Note" {
    const alloc = std.testing.allocator;
    const xml = "<Auth><ErrorCode>20013</ErrorCode><Message><![CDATA[HID blocked]]></Message></Auth>";
    const m = try mapEcErrorMessage(alloc, 20013, xml);
    defer alloc.free(m);
    try std.testing.expectEqualStrings("HID blocked", m);

    const xml_note = "<Auth><ErrorCode>20099</ErrorCode><Note>Check device</Note></Auth>";
    const m2 = try mapEcErrorMessage(alloc, 20099, xml_note);
    defer alloc.free(m2);
    try std.testing.expectEqualStrings("Check device", m2);
}

test "isTimeQuerySessionActive detects active vs expired sessions" {
    const alloc = std.testing.allocator;
    try std.testing.expect(try isTimeQuerySessionActive(alloc, "<Auth><ErrorCode>1</ErrorCode></Auth>"));
    try std.testing.expect(!(try isTimeQuerySessionActive(alloc, "<Auth><ErrorCode>20014</ErrorCode></Auth>")));
    try std.testing.expect(!(try isTimeQuerySessionActive(alloc, "<Auth><ErrorCode>20026</ErrorCode></Auth>")));
    try std.testing.expect(!(try isTimeQuerySessionActive(alloc, "<Auth><ErrorCode>1</ErrorCode><Data>logout=done</Data></Auth>")));
}
