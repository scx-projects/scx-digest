package dev.scx.digest.test;

import dev.scx.digest.ScxDigest;
import org.testng.Assert;
import org.testng.annotations.Test;

public class ScxDigestTest {

    public static void main(String[] args) {
        test1();
    }

    @Test
    public static void test1() {
        var sha1 = ScxDigest.sha1Hex("123");
        var sha256 = ScxDigest.sha256Hex("123");
        var sha384 = ScxDigest.sha384Hex("123");
        var sha512 = ScxDigest.sha512Hex("123");
        var md5 = ScxDigest.md5Hex("123");
        var crc32 = ScxDigest.crc32Hex("123");
        var crc32c = ScxDigest.crc32cHex("123");
        Assert.assertEquals(sha1, "40bd001563085fc35165329ea1ff5c5ecbdbbeef");
        Assert.assertEquals(sha256, "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3");
        Assert.assertEquals(sha384, "9a0a82f0c0cf31470d7affede3406cc9aa8410671520b727044eda15b4c25532a9b5cd8aaf9cec4919d76255b6bfb00f");
        Assert.assertEquals(sha512, "3c9909afec25354d551dae21590bb26e38d53f2173b8d3dc3eee4c047e7ab1c1eb8b85103e3be7ba613b31bb5c9c36214dc9f14a42fd7a2fdb84856bca5c44c2");
        Assert.assertEquals(md5, "202cb962ac59075b964b07152d234b70");
        Assert.assertEquals(crc32, "884863d2");
        Assert.assertEquals(crc32c, "107b2fb2");
    }

}
