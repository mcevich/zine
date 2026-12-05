//! Content hash state of one site asset, used by `Asset.linkHashed()`.
//!
//! `Build.site_assets_hashed` holds one of these per site asset, indexed like
//! `Build.site_assets`. The digest is computed on first use and then shared
//! by every render thread: the first caller moves `state` from `unhashed` to
//! `hashing`, computes the digest and publishes it by storing `ready`.

const HashedAsset = @This();

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const Sha256 = std.crypto.hash.sha2.Sha256;

/// Number of `linkHashed()` references. When greater than zero the asset is
/// also installed under its hashed name.
rc: std.atomic.Value(u32) = .init(0),
state: std.atomic.Value(State) = .init(.unhashed),
/// Lowercase hex of the first `digest_len` bytes of the SHA-256 of the asset
/// contents. Only valid once `state` is `ready`.
digest: [digest_len * 2]u8 = undefined,

pub const digest_len = 8;
pub const State = enum(u8) { unhashed, hashing, ready };

/// Returns the hex digest of the asset at `sub_path` inside `dir`, reading
/// and hashing the file on first use. Safe to call from multiple threads.
pub fn getDigest(
    ha: *HashedAsset,
    io: Io,
    gpa: Allocator,
    dir: Io.Dir,
    sub_path: []const u8,
) ![]const u8 {
    while (true) switch (ha.state.load(.acquire)) {
        .ready => return &ha.digest,
        .hashing => std.atomic.spinLoopHint(),
        .unhashed => {
            if (ha.state.cmpxchgStrong(
                .unhashed,
                .hashing,
                .acquire,
                .monotonic,
            ) != null) continue;
            // Let another thread retry instead of spinning forever.
            errdefer ha.state.store(.unhashed, .release);

            const data = try dir.readFileAlloc(io, sub_path, gpa, .unlimited);
            defer gpa.free(data);

            var full: [Sha256.digest_length]u8 = undefined;
            Sha256.hash(data, &full, .{});
            ha.digest = std.fmt.bytesToHex(full[0..digest_len].*, .lower);
            ha.state.store(.ready, .release);
            return &ha.digest;
        },
    };
}

/// Writes `sub_path` with `digest` inserted before the file extension:
///
///     css/style.css -> css/style.<digest>.css
///     LICENSE       -> LICENSE.<digest>
///     .htaccess     -> .htaccess.<digest>
pub fn writePath(w: *Writer, sub_path: []const u8, digest: []const u8) !void {
    const base_start = if (std.mem.lastIndexOfScalar(u8, sub_path, '/')) |i| i + 1 else 0;
    const basename = sub_path[base_start..];
    const ext_start = if (std.mem.lastIndexOfScalar(u8, basename, '.')) |i|
        if (i == 0) sub_path.len else base_start + i
    else
        sub_path.len;

    try w.print("{s}.{s}{s}", .{
        sub_path[0..ext_start],
        digest,
        sub_path[ext_start..],
    });
}

test writePath {
    const cases = [_][2][]const u8{
        .{ "css/style.css", "css/style.0011223344556677.css" },
        .{ "style.min.css", "style.min.0011223344556677.css" },
        .{ "LICENSE", "LICENSE.0011223344556677" },
        .{ ".htaccess", ".htaccess.0011223344556677" },
        .{ "a.b/LICENSE", "a.b/LICENSE.0011223344556677" },
    };
    for (cases) |c| {
        var buf: [64]u8 = undefined;
        var w: Writer = .fixed(&buf);
        try writePath(&w, c[0], "0011223344556677");
        try std.testing.expectEqualStrings(c[1], w.buffered());
    }
}
