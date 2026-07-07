package dev.scx.digest;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.function.Supplier;
import java.util.zip.CRC32;
import java.util.zip.CRC32C;
import java.util.zip.Checksum;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.security.MessageDigest.getInstance;

/// ScxDigest
///
/// 此处的 Digest 泛指所有 对原始数据的压缩性代表,
/// 所以同时包含 Digest 和 Checksum.
///
/// - 注意 !!! 返回的十六进制均为小写格式
///
/// @author scx567888
public final class ScxDigest {

    /// 此缓冲区大小在内存和速度的综合测试中表现较优
    private static final int DEFAULT_BUFFER_SIZE = 1024 * 64;

    private static final HexFormat HEX_FORMAT = HexFormat.of().withLowerCase();

    // ************  digest START *****************

    public static byte[] digest(byte[] data, String algorithm) throws NoSuchAlgorithmException {
        if (data == null) {
            throw new NullPointerException("Data must not be null !!!");
        }
        return updateDigest(getInstance(algorithm), data).digest();
    }

    public static byte[] digest(String data, String algorithm) throws NoSuchAlgorithmException {
        if (data == null) {
            throw new NullPointerException("Data must not be null !!!");
        }
        return updateDigest(getInstance(algorithm), data).digest();
    }

    public static byte[] digest(InputStream data, String algorithm) throws IOException, NoSuchAlgorithmException {
        if (data == null) {
            throw new NullPointerException("Data must not be null !!!");
        }
        return updateDigest(getInstance(algorithm), data).digest();
    }

    public static byte[] digest(File data, String algorithm) throws IOException, NoSuchAlgorithmException {
        if (data == null) {
            throw new NullPointerException("Data must not be null !!!");
        }
        return updateDigest(getInstance(algorithm), data).digest();
    }

    public static long digest(byte[] data, Supplier<Checksum> checksumSupplier) {
        if (data == null) {
            throw new NullPointerException("Data must not be null !!!");
        }
        return updateChecksum(checksumSupplier.get(), data).getValue();
    }

    public static long digest(String data, Supplier<Checksum> checksumSupplier) {
        if (data == null) {
            throw new NullPointerException("Data must not be null !!!");
        }
        return updateChecksum(checksumSupplier.get(), data).getValue();
    }

    public static long digest(InputStream data, Supplier<Checksum> checksumSupplier) throws IOException {
        if (data == null) {
            throw new NullPointerException("Data must not be null !!!");
        }
        return updateChecksum(checksumSupplier.get(), data).getValue();
    }

    public static long digest(File data, Supplier<Checksum> checksumSupplier) throws IOException {
        if (data == null) {
            throw new NullPointerException("Data must not be null !!!");
        }
        return updateChecksum(checksumSupplier.get(), data).getValue();
    }

    // ************  digest END *****************

    // ************  digestHex START *****************

    public static String digestHex(byte[] data, String algorithm) throws NoSuchAlgorithmException {
        return HEX_FORMAT.formatHex(digest(data, algorithm));
    }

    public static String digestHex(String data, String algorithm) throws NoSuchAlgorithmException {
        return HEX_FORMAT.formatHex(digest(data, algorithm));
    }

    public static String digestHex(InputStream data, String algorithm) throws IOException, NoSuchAlgorithmException {
        return HEX_FORMAT.formatHex(digest(data, algorithm));
    }

    public static String digestHex(File data, String algorithm) throws IOException, NoSuchAlgorithmException {
        return HEX_FORMAT.formatHex(digest(data, algorithm));
    }

    public static String digestHex(byte[] data, Supplier<Checksum> checksumSupplier) {
        return HEX_FORMAT.toHexDigits((int) digest(data, checksumSupplier));
    }

    public static String digestHex(String data, Supplier<Checksum> checksumSupplier) {
        return HEX_FORMAT.toHexDigits((int) digest(data, checksumSupplier));
    }

    public static String digestHex(InputStream data, Supplier<Checksum> checksumSupplier) throws IOException {
        return HEX_FORMAT.toHexDigits((int) digest(data, checksumSupplier));
    }

    public static String digestHex(File data, Supplier<Checksum> checksumSupplier) throws IOException {
        return HEX_FORMAT.toHexDigits((int) digest(data, checksumSupplier));
    }

    // ************  digestHex END *****************

    // ************  sha1 START *****************

    public static byte[] sha1(byte[] data) {
        return digestUnchecked(data, "SHA-1");
    }

    public static byte[] sha1(String data) {
        return digestUnchecked(data, "SHA-1");
    }

    public static byte[] sha1(InputStream data) throws IOException {
        return digestUnchecked(data, "SHA-1");
    }

    public static byte[] sha1(File data) throws IOException {
        return digestUnchecked(data, "SHA-1");
    }

    public static String sha1Hex(byte[] data) {
        return digestHexUnchecked(data, "SHA-1");
    }

    public static String sha1Hex(String data) {
        return digestHexUnchecked(data, "SHA-1");
    }

    public static String sha1Hex(InputStream data) throws IOException {
        return digestHexUnchecked(data, "SHA-1");
    }

    public static String sha1Hex(File data) throws IOException {
        return digestHexUnchecked(data, "SHA-1");
    }

    // ************  sha256 START *****************

    public static byte[] sha256(byte[] data) {
        return digestUnchecked(data, "SHA-256");
    }

    public static byte[] sha256(String data) {
        return digestUnchecked(data, "SHA-256");
    }

    public static byte[] sha256(InputStream data) throws IOException {
        return digestUnchecked(data, "SHA-256");
    }

    public static byte[] sha256(File data) throws IOException {
        return digestUnchecked(data, "SHA-256");
    }

    public static String sha256Hex(byte[] data) {
        return digestHexUnchecked(data, "SHA-256");
    }

    public static String sha256Hex(String data) {
        return digestHexUnchecked(data, "SHA-256");
    }

    public static String sha256Hex(InputStream data) throws IOException {
        return digestHexUnchecked(data, "SHA-256");
    }

    public static String sha256Hex(File data) throws IOException {
        return digestHexUnchecked(data, "SHA-256");
    }

    // ************  sha384 START *****************

    public static byte[] sha384(byte[] data) {
        return digestUnchecked(data, "SHA-384");
    }

    public static byte[] sha384(String data) {
        return digestUnchecked(data, "SHA-384");
    }

    public static byte[] sha384(InputStream data) throws IOException {
        return digestUnchecked(data, "SHA-384");
    }

    public static byte[] sha384(File data) throws IOException {
        return digestUnchecked(data, "SHA-384");
    }

    public static String sha384Hex(byte[] data) {
        return digestHexUnchecked(data, "SHA-384");
    }

    public static String sha384Hex(String data) {
        return digestHexUnchecked(data, "SHA-384");
    }

    public static String sha384Hex(InputStream data) throws IOException {
        return digestHexUnchecked(data, "SHA-384");
    }

    public static String sha384Hex(File data) throws IOException {
        return digestHexUnchecked(data, "SHA-384");
    }

    // ************  sha512 START *****************

    public static byte[] sha512(byte[] data) {
        return digestUnchecked(data, "SHA-512");
    }

    public static byte[] sha512(String data) {
        return digestUnchecked(data, "SHA-512");
    }

    public static byte[] sha512(InputStream data) throws IOException {
        return digestUnchecked(data, "SHA-512");
    }

    public static byte[] sha512(File data) throws IOException {
        return digestUnchecked(data, "SHA-512");
    }

    public static String sha512Hex(byte[] data) {
        return digestHexUnchecked(data, "SHA-512");
    }

    public static String sha512Hex(String data) {
        return digestHexUnchecked(data, "SHA-512");
    }

    public static String sha512Hex(InputStream data) throws IOException {
        return digestHexUnchecked(data, "SHA-512");
    }

    public static String sha512Hex(File data) throws IOException {
        return digestHexUnchecked(data, "SHA-512");
    }

    // ************  md5 START *****************

    public static byte[] md5(byte[] data) {
        return digestUnchecked(data, "MD5");
    }

    public static byte[] md5(String data) {
        return digestUnchecked(data, "MD5");
    }

    public static byte[] md5(InputStream data) throws IOException {
        return digestUnchecked(data, "MD5");
    }

    public static byte[] md5(File data) throws IOException {
        return digestUnchecked(data, "MD5");
    }

    public static String md5Hex(byte[] data) {
        return digestHexUnchecked(data, "MD5");
    }

    public static String md5Hex(String data) {
        return digestHexUnchecked(data, "MD5");
    }

    public static String md5Hex(InputStream data) throws IOException {
        return digestHexUnchecked(data, "MD5");
    }

    public static String md5Hex(File data) throws IOException {
        return digestHexUnchecked(data, "MD5");
    }

    // ************  crc32 START *****************

    public static long crc32(byte[] data) {
        return digest(data, CRC32::new);
    }

    public static long crc32(String data) {
        return digest(data, CRC32::new);
    }

    public static long crc32(InputStream data) throws IOException {
        return digest(data, CRC32::new);
    }

    public static long crc32(File data) throws IOException {
        return digest(data, CRC32::new);
    }

    public static String crc32Hex(byte[] data) {
        return digestHex(data, CRC32::new);
    }

    public static String crc32Hex(String data) {
        return digestHex(data, CRC32::new);
    }

    public static String crc32Hex(InputStream data) throws IOException {
        return digestHex(data, CRC32::new);
    }

    public static String crc32Hex(File data) throws IOException {
        return digestHex(data, CRC32::new);
    }

    // ************  crc32c START *****************

    public static long crc32c(byte[] data) {
        return digest(data, CRC32C::new);
    }

    public static long crc32c(String data) {
        return digest(data, CRC32C::new);
    }

    public static long crc32c(InputStream data) throws IOException {
        return digest(data, CRC32C::new);
    }

    public static long crc32c(File data) throws IOException {
        return digest(data, CRC32C::new);
    }

    public static String crc32cHex(byte[] data) {
        return digestHex(data, CRC32C::new);
    }

    public static String crc32cHex(String data) {
        return digestHex(data, CRC32C::new);
    }

    public static String crc32cHex(InputStream data) throws IOException {
        return digestHex(data, CRC32C::new);
    }

    public static String crc32cHex(File data) throws IOException {
        return digestHex(data, CRC32C::new);
    }

    // ********************* 辅助函数 START *****************

    /// 此方法假定 指定算法一定存在 所以不向外显式抛出 [NoSuchAlgorithmException] 异常 . 下同
    ///
    /// @param data      data
    /// @param algorithm algorithm
    /// @return digest
    private static byte[] digestUnchecked(byte[] data, String algorithm) {
        try {
            return digest(data, algorithm);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] digestUnchecked(String data, String algorithm) {
        try {
            return digest(data, algorithm);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] digestUnchecked(InputStream data, String algorithm) throws IOException {
        try {
            return digest(data, algorithm);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] digestUnchecked(File data, String algorithm) throws IOException {
        try {
            return digest(data, algorithm);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String digestHexUnchecked(byte[] data, String algorithm) {
        try {
            return digestHex(data, algorithm);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String digestHexUnchecked(String data, String algorithm) {
        try {
            return digestHex(data, algorithm);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String digestHexUnchecked(InputStream data, String algorithm) throws IOException {
        try {
            return digestHex(data, algorithm);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String digestHexUnchecked(File data, String algorithm) throws IOException {
        try {
            return digestHex(data, algorithm);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static MessageDigest updateDigest(MessageDigest messageDigest, byte[] data) {
        messageDigest.update(data);
        return messageDigest;
    }

    private static MessageDigest updateDigest(MessageDigest messageDigest, String data) {
        messageDigest.update(data.getBytes(UTF_8));
        return messageDigest;
    }

    private static MessageDigest updateDigest(MessageDigest messageDigest, InputStream data) throws IOException {
        var buffer = new byte[DEFAULT_BUFFER_SIZE];
        int read = data.read(buffer);
        while (read != -1) {
            messageDigest.update(buffer, 0, read);
            read = data.read(buffer);
        }
        return messageDigest;
    }

    private static MessageDigest updateDigest(MessageDigest digest, File data) throws IOException {
        try (var inputStream = new FileInputStream(data)) {
            return updateDigest(digest, inputStream);
        }
    }

    private static Checksum updateChecksum(Checksum checksum, byte[] data) {
        checksum.update(data);
        return checksum;
    }

    private static Checksum updateChecksum(Checksum checksum, String data) {
        checksum.update(data.getBytes(UTF_8));
        return checksum;
    }

    private static Checksum updateChecksum(Checksum checksum, InputStream inputStream) throws IOException {
        var buffer = new byte[DEFAULT_BUFFER_SIZE];
        int read = inputStream.read(buffer);
        while (read != -1) {
            checksum.update(buffer, 0, read);
            read = inputStream.read(buffer);
        }
        return checksum;
    }

    private static Checksum updateChecksum(Checksum checksum, File data) throws IOException {
        try (var inputStream = new FileInputStream(data)) {
            return updateChecksum(checksum, inputStream);
        }
    }

    // ********************* 辅助函数 END *****************

}
