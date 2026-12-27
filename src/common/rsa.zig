const std = @import("std");
const c_api = @import("c_api.zig");

/// Returns the byte length of a hex-encoded RSA modulus.
fn modulusByteLen(allocator: std.mem.Allocator, modulus_hex: []const u8) !usize {
    if (modulus_hex.len == 0) return error.InvalidRsaKey;
    var n = try std.math.big.int.Managed.init(allocator);
    defer n.deinit();
    try n.setString(16, modulus_hex);
    const bits = n.bitCountAbs();
    if (bits < 64) return error.InvalidRsaKey;
    return (bits + 7) / 8;
}

/// Encrypts `plaintext` with PKCS#1 v1.5 Type-2 padding using the hex-encoded RSA modulus
/// and public exponent, matching Sangfor `RSAKey.encrypt` / `FixEncryptLength`.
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

/// Splits `plaintext` into chunks matching Sangfor aTrust `fv()` (`min(245, mod_bytes - 11)`)
/// and concatenates each chunk's hex RSA ciphertext.
pub fn rsaEncryptHexChunked(
    allocator: std.mem.Allocator,
    modulus_hex: []const u8,
    exponent: u64,
    plaintext: []const u8,
) ![]u8 {
    if (exponent == 0) return error.InvalidRsaKey;
    const mod_bytes = try modulusByteLen(allocator, modulus_hex);
    if (mod_bytes <= 11) return error.InvalidRsaKey;
    const chunk_size = @min(@as(usize, 245), mod_bytes - 11);

    if (plaintext.len <= chunk_size) {
        return try rsaEncryptHex(allocator, modulus_hex, exponent, plaintext);
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var pos: usize = 0;
    while (pos < plaintext.len) {
        const end = @min(pos + chunk_size, plaintext.len);
        const block = try rsaEncryptHex(allocator, modulus_hex, exponent, plaintext[pos..end]);
        defer allocator.free(block);
        try out.appendSlice(allocator, block);
        pos = end;
    }
    return try out.toOwnedSlice(allocator);
}

test "rsaEncryptHex handles single block and chunked encryption" {
    const alloc = std.testing.allocator;
    // 512-bit RSA modulus (64 bytes -> 128 hex chars, max chunk = 53 bytes)
    const mod_hex = "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809" ++
        "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f80b";

    const single = try rsaEncryptHexChunked(alloc, mod_hex, 65537, "secret_rand");
    defer alloc.free(single);
    try std.testing.expectEqual(@as(usize, 128), single.len);

    // 70 bytes > 53 bytes -> 2 chunks -> 256 hex chars
    const long_plain = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01234567";
    const chunked = try rsaEncryptHexChunked(alloc, mod_hex, 65537, long_plain);
    defer alloc.free(chunked);
    try std.testing.expectEqual(@as(usize, 256), chunked.len);
    for (chunked) |ch| {
        try std.testing.expect((ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f'));
    }
}
