const std = @import("std");
const builtin = @import("builtin");
const lib = @import("lib.zig");

const openssl = lib.openssl;

const posix = std.posix;

const Conn = lib.Conn;
const Allocator = std.mem.Allocator;
const Io = std.Io;

const DEFAULT_HOST = "127.0.0.1";

pub const Stream = if (lib.has_openssl) TLSStream else PlainStream;

const TLSStream = struct {
    valid: bool,
    ssl: ?*openssl.SSL,
    transport: ?*Transport,
    stream: Io.net.Stream,
    io: Io,

    pub fn connect(io: Io, allocator: Allocator, opts: Conn.Opts, ctx_: ?*openssl.SSL_CTX) !Stream {
        const plain = try PlainStream.connect(io, allocator, opts, null);
        errdefer plain.close();

        const stream = plain.stream;

        var ssl: ?*openssl.SSL = null;
        var transport: ?*Transport = null;
        if (ctx_) |ctx| {
            // PostgreSQL TLS starts off as a plain connection which we upgrade
            try writeStream(stream, io, &.{ 0, 0, 0, 8, 4, 210, 22, 47 });
            var buf = [1]u8{0};
            _ = try readStream(stream, io, &buf);
            if (buf[0] != 'S') {
                return error.SSLNotSupportedByServer;
            }

            const t = try Transport.create(allocator, io, stream);
            // runs after SSL_free, which still uses it
            errdefer t.destroy();
            transport = t;

            ssl = openssl.SSL_new(ctx) orelse return error.SSLNewFailed;
            errdefer openssl.SSL_free(ssl);

            const host = opts.host orelse DEFAULT_HOST;
            const hostz = opts._hostz orelse try allocator.dupeSentinel(u8, host, 0);
            defer if (opts._hostz == null) allocator.free(hostz);

            // an ip address isn't sent as the server name
            if (isHostName(host) and openssl.SSL_set_tlsext_host_name(ssl, hostz.ptr) != 1) {
                return error.SSLHostNameFailed;
            }
            switch (opts.tls) {
                .verify_full => {
                    try expectHost(ssl.?, hostz);
                    openssl.SSL_set_verify(ssl, openssl.SSL_VERIFY_PEER, null);
                },
                else => {},
            }

            try t.attach(ssl.?);

            {
                const ret = openssl.SSL_connect(ssl);
                if (ret != 1) {
                    // First, because without a session the verify result is an
                    // error too, and would hide a cancelation.
                    if (t.err) |err| return err;
                    const verification_code = openssl.SSL_get_verify_result(ssl);
                    if (comptime lib._stderr_tls) {
                        lib.printSSLError();
                    }
                    if (verification_code != openssl.X509_V_OK) {
                        if (comptime lib._stderr_tls) {
                            std.debug.print("ssl verification error: {s}\n", .{openssl.X509_verify_cert_error_string(verification_code)});
                        }
                        return verificationError(verification_code);
                    }
                    return error.SSLConnectFailed;
                }
            }
        }

        return .{
            .ssl = ssl,
            .transport = transport,
            .valid = true,
            .stream = stream,
            .io = io,
        };
    }

    pub fn close(self: *Stream) void {
        if (self.ssl) |ssl| {
            if (self.valid) {
                // like sendTerminate, the goodbye must not take a cancelation
                // that is meant for the caller
                const prev = self.io.swapCancelProtection(.blocked);
                defer _ = self.io.swapCancelProtection(prev);
                _ = openssl.SSL_shutdown(ssl);
                self.valid = false;
            }
            openssl.SSL_free(ssl);
            self.transport.?.destroy();
        }
        self.stream.close(self.io);
    }

    pub fn shutdown(self: *const Stream, how: Io.net.ShutdownHow) !void {
        return self.stream.shutdown(self.io, how);
    }

    pub fn writeAll(self: *Stream, data: []const u8) !void {
        if (self.ssl) |ssl| {
            const result = openssl.SSL_write(ssl, data.ptr, @intCast(data.len));
            if (result <= 0) {
                self.valid = false;
                return self.transport.?.err orelse error.SSLWriteFailed;
            }
            return;
        }
        return writeStream(self.stream, self.io, data);
    }

    pub fn read(self: *Stream, buf: []u8) !usize {
        if (self.ssl) |ssl| {
            var read_len: usize = undefined;
            const result = openssl.SSL_read_ex(ssl, buf.ptr, @intCast(buf.len), &read_len);
            if (result <= 0) {
                self.valid = false;
                return self.transport.?.err orelse error.SSLReadFailed;
            }
            return read_len;
        }

        return readStream(self.stream, self.io, buf);
    }
};

// Moves OpenSSL's bytes through Io, the way PlainStream does. If OpenSSL read the
// socket itself, a cancelation couldn't end the wait, and any signal would.
const Transport = struct {
    io: Io,
    stream: Io.net.Stream,
    allocator: Allocator,
    method: *openssl.BIO_METHOD,
    // why the last read or write failed; OpenSSL only passes on that it did
    err: ?Error = null,

    const Error = Io.net.Stream.Reader.Error || Io.net.Stream.Writer.Error ||
        error{ EndOfStream, ReadFailed, WriteFailed };

    // On the heap because the BIO points to it, while a Stream is copied around.
    fn create(allocator: Allocator, io: Io, stream: Io.net.Stream) !*Transport {
        const self = try allocator.create(Transport);
        errdefer allocator.destroy(self);
        const method = openssl.BIO_meth_new(0, "pg.zig") orelse return error.SSLTransportFailed;
        errdefer openssl.BIO_meth_free(method);
        if (openssl.BIO_meth_set_read(method, onRead) != 1 or
            openssl.BIO_meth_set_write(method, onWrite) != 1 or
            openssl.BIO_meth_set_ctrl(method, onCtrl) != 1)
        {
            return error.SSLTransportFailed;
        }
        self.* = .{ .io = io, .stream = stream, .allocator = allocator, .method = method };
        return self;
    }

    // The SSL using it must be freed first.
    fn destroy(self: *Transport) void {
        openssl.BIO_meth_free(self.method);
        self.allocator.destroy(self);
    }

    fn attach(self: *Transport, ssl: *openssl.SSL) !void {
        const bio = openssl.BIO_new(self.method) orelse return error.SSLTransportFailed;
        openssl.BIO_set_data(bio, self);
        openssl.BIO_set_init(bio, 1);
        // the ssl owns the bio from here on
        openssl.SSL_set_bio(ssl, bio, bio);
    }

    fn from(bio: ?*openssl.BIO) *Transport {
        return @ptrCast(@alignCast(openssl.BIO_get_data(bio)));
    }

    fn onRead(bio: ?*openssl.BIO, buf: [*c]u8, len: c_int) callconv(.c) c_int {
        if (len <= 0) return 0;
        const self = from(bio);
        const n = readStream(self.stream, self.io, buf[0..@intCast(len)]) catch |err| {
            self.err = err;
            return -1;
        };
        return @intCast(n);
    }

    fn onWrite(bio: ?*openssl.BIO, buf: [*c]const u8, len: c_int) callconv(.c) c_int {
        if (len <= 0) return 0;
        const self = from(bio);
        writeStream(self.stream, self.io, buf[0..@intCast(len)]) catch |err| {
            self.err = err;
            return -1;
        };
        return len;
    }

    fn onCtrl(_: ?*openssl.BIO, cmd: c_int, _: c_long, _: ?*anyopaque) callconv(.c) c_long {
        // writes aren't buffered, so there is never anything to flush
        return @intFromBool(cmd == openssl.BIO_CTRL_FLUSH);
    }
};

const PlainStream = struct {
    io: Io,
    stream: Io.net.Stream,

    pub fn connect(io: Io, _: Allocator, opts: Conn.Opts, _: anytype) !PlainStream {
        const host = opts.host orelse DEFAULT_HOST;
        const is_unix = host.len > 0 and host[0] == '/';

        const stream = try blk: {
            if (is_unix) {
                if (comptime Io.net.has_unix_sockets == false or std.posix.AF == void) {
                    return error.UnixPathNotSupported;
                }
                const addr: Io.net.UnixAddress = try .init(host);
                break :blk addr.connect(io);
            }
            const port = opts.port orelse 5432;
            if (std.mem.findScalar(u8, host, ':') != null) {
                // an IPv6 address isn't a valid host name
                const addr: Io.net.IpAddress = try .parseIp6(host, port);
                break :blk addr.connect(io, .{ .mode = .stream });
            }
            const hostname: Io.net.HostName = try .init(host);
            break :blk hostname.connect(io, port, .{ .mode = .stream });
        };
        errdefer stream.close(io);

        if (is_unix == false) {
            try setKeepalive(stream.socket.handle, opts);
            setNoDelay(stream.socket.handle);
        }

        return .{
            .io = io,
            .stream = stream,
        };
    }

    pub fn close(self: *const PlainStream) void {
        self.stream.close(self.io);
    }

    pub fn shutdown(self: *const PlainStream, how: Io.net.ShutdownHow) !void {
        return self.stream.shutdown(self.io, how);
    }

    pub fn writeAll(self: *const PlainStream, data: []const u8) !void {
        return writeStream(self.stream, self.io, data);
    }

    pub fn read(self: *const PlainStream, buf: []u8) !usize {
        return readStream(self.stream, self.io, buf);
    }
};

const TCP = switch (builtin.os.tag) {
    // Zig doesn't expose these /shrug
    .freebsd, .dragonfly => struct {
        pub const KEEPIDLE = 256;
        pub const KEEPINTVL = 512;
        pub const KEEPCNT = 1024;
    },
    .netbsd => struct {
        pub const KEEPIDLE = 3;
        pub const KEEPINTVL = 5;
        pub const KEEPCNT = 6;
    },
    .illumos => struct {
        pub const KEEPIDLE = 0x22;
        pub const KEEPCNT = 0x23;
        pub const KEEPINTVL = 0x24;
    },
    else => if (posix.TCP == void) struct {} else posix.TCP,
};

// The startup, TLS and auth exchanges are small writes that each wait for a
// reply, so Nagle's algorithm holding them back for a delayed ACK stalls the
// connect by tens of milliseconds. A query that TLS splits over several records
// waits the same way. Best effort, like the keepalive options.
fn setNoDelay(handle: posix.socket_t) void {
    if (comptime !@hasDecl(TCP, "NODELAY")) return;
    const on: c_int = 1;
    setsockopt(handle, posix.IPPROTO.TCP, TCP.NODELAY, std.mem.asBytes(&on)) catch {};
}

fn setKeepalive(handle: posix.socket_t, opts: Conn.Opts) !void {
    if (opts.keepalive == false) {
        return;
    }
    const on: c_int = 1;
    try setsockopt(handle, posix.SOL.SOCKET, posix.SO.KEEPALIVE, std.mem.asBytes(&on));

    const level = posix.IPPROTO.TCP;

    if (opts.keepalive_idle) |idle| {
        const optname: ?u32 = comptime if (@hasDecl(TCP, "KEEPIDLE"))
            TCP.KEEPIDLE
        else if (@hasDecl(TCP, "KEEPALIVE"))
            TCP.KEEPALIVE
        else
            null;
        if (optname) |name| {
            const v: c_int = @intCast(idle);
            setsockopt(handle, level, name, std.mem.asBytes(&v)) catch {};
        }
    }

    if (opts.keepalive_interval) |intvl| {
        if (comptime @hasDecl(TCP, "KEEPINTVL")) {
            const v: c_int = @intCast(intvl);
            setsockopt(handle, level, TCP.KEEPINTVL, std.mem.asBytes(&v)) catch {};
        }
    }

    if (opts.keepalive_count) |cnt| {
        if (comptime @hasDecl(TCP, "KEEPCNT")) {
            const v: c_int = @intCast(cnt);
            setsockopt(handle, level, TCP.KEEPCNT, std.mem.asBytes(&v)) catch {};
        }
    }
}

fn setsockopt(fd: posix.socket_t, level: i32, optname: u32, opt: []const u8) !void {
    if (@import("builtin").os.tag != .windows) {
        return posix.setsockopt(fd, level, optname, opt);
    }

    const SO = posix.SO;
    const SOL = posix.SOL;
    const timeval = posix.timeval;

    var ms_buf: u32 = 0;
    var opt_ptr: [*]const u8 = opt.ptr;
    var opt_len: i32 = @intCast(opt.len);
    if (level == SOL.SOCKET and (optname == SO.RCVTIMEO or optname == SO.SNDTIMEO) and opt.len == @sizeOf(timeval)) {
        const tv: *const timeval = @ptrCast(@alignCast(opt.ptr));
        const total_ms = @as(i64, tv.sec) * 1000 + @divTrunc(@as(i64, tv.usec), 1000);
        ms_buf = if (total_ms < 0) 0 else @intCast(@min(total_ms, std.math.maxInt(u32)));
        opt_ptr = @ptrCast(&ms_buf);
        opt_len = @sizeOf(u32);
    }

    const in: []const u8 = @ptrCast(&std.os.windows.AFD.SOCKOPT_INFO{
        .mode = .set,
        .level = level,
        .optname = optname,
        .optval = opt_ptr,
        .optlen = @intCast(opt_len),
    });

    var iosb: std.os.windows.IO_STATUS_BLOCK = undefined;
    switch (std.os.windows.ntdll.NtDeviceIoControlFile(
        fd,
        null, // event
        null, // APC routine
        null, // APC context
        &iosb,
        std.os.windows.IOCTL.AFD.SOCKOPT,
        if (in.len > 0) in.ptr else null,
        @intCast(in.len),
        null,
        0,
    )) {
        .SUCCESS => return,
        .CANCELLED => return error.Canceled,
        .INSUFFICIENT_RESOURCES => return error.SystemResources,
        else => |status| return std.os.windows.unexpectedStatus(status),
    }
}

fn readStream(stream: Io.net.Stream, io: Io, buf: []u8) !usize {
    var vecs: [1][]u8 = .{buf};
    var reader = stream.reader(io, &.{});
    const r = &reader.interface;
    return r.readVec(&vecs) catch |err| switch (err) {
        error.ReadFailed => return reader.err orelse err,
        else => return err,
    };
}

fn writeStream(stream: Io.net.Stream, io: Io, data: []const u8) !void {
    var buf: [1024]u8 = undefined;
    var writer = stream.writer(io, &buf);
    const w = &writer.interface;
    w.writeAll(data) catch |err| switch (err) {
        error.WriteFailed => return writer.err orelse err,
    };
    w.flush() catch |err| switch (err) {
        error.WriteFailed => return writer.err orelse err,
    };
}

// Sends a best-effort Terminate ('X') message, shielded from cancellation so
// teardown can't be interrupted.
pub fn sendTerminate(stream: *Stream, io: Io) void {
    const prev = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(prev);
    stream.writeAll(&.{ 'X', 0, 0, 0, 4 }) catch {};
}

// Makes the handshake fail unless the certificate is for this host. Without it,
// any certificate from a trusted CA is accepted, whoever it was issued to.
fn expectHost(ssl: *openssl.SSL, host: [:0]const u8) !void {
    // an empty name would turn the check off
    if (host.len == 0) return error.SSLHostNameFailed;
    if (isHostName(host)) {
        openssl.SSL_set_hostflags(ssl, openssl.X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        if (openssl.SSL_set1_host(ssl, host.ptr) != 1) return error.SSLHostNameFailed;
        return;
    }
    // an address is matched against the certificate's IP addresses, not its names
    const param = openssl.SSL_get0_param(ssl);
    if (openssl.X509_VERIFY_PARAM_set1_ip_asc(param, host.ptr) != 1) return error.SSLHostNameFailed;
}

// Names the common causes, so that a caller can tell a wrong host from a CA it
// doesn't trust.
fn verificationError(code: c_long) error{
    SSLCertificateHostMismatch,
    SSLCertificateUntrusted,
    SSLCertificateExpired,
    SSLCertificationVerificationError,
} {
    return switch (code) {
        openssl.X509_V_ERR_HOSTNAME_MISMATCH,
        openssl.X509_V_ERR_IP_ADDRESS_MISMATCH,
        => error.SSLCertificateHostMismatch,
        openssl.X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT,
        openssl.X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
        openssl.X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE,
        openssl.X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT,
        openssl.X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN,
        => error.SSLCertificateUntrusted,
        openssl.X509_V_ERR_CERT_HAS_EXPIRED => error.SSLCertificateExpired,
        else => error.SSLCertificationVerificationError,
    };
}

fn isHostName(host: []const u8) bool {
    if (std.mem.findScalar(u8, host, ':') != null) {
        // IPv6
        return false;
    }
    return std.mem.findNone(u8, host, "0123456789.") != null;
}

const windows = @import("windows.zig");

test "Stream: connect to an IPv6 address" {
    const t = lib.testing;
    const loopback: Io.net.IpAddress = try .parseIp6("::1", 0);
    var server = loopback.listen(t.io, .{}) catch return error.SkipZigTest;
    defer server.deinit(t.io);

    const stream = try PlainStream.connect(t.io, t.allocator, .{ .host = "::1", .port = server.socket.address.getPort() }, null);
    stream.close();

    try t.expectError(error.InvalidHostName, PlainStream.connect(t.io, t.allocator, .{ .host = "not a host" }, null));
}
