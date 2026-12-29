package cn.oily.gnoixpair;

import android.util.Base64;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.text.SimpleDateFormat;
import java.util.Calendar;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;

/**
 * Classic Lockdown pairing certificates, mirroring desktop GnoixPair:
 * Root CA (serial 1) signs Host (2) and Device (3) certs, SHA256withRSA,
 * 10-year validity. X.509 DER is encoded by hand (no BouncyCastle dependency).
 */
public final class Certs {
    private Certs() {}

    public static final class Bundle {
        public byte[] rootCertPem;
        public byte[] rootKeyPem;
        public byte[] hostCertPem;
        public byte[] hostKeyPem;
        public byte[] deviceCertPem;
        public PrivateKey hostPrivateKey;
        public byte[] hostCertDer;
    }

    public static Bundle generate(byte[] devicePublicKeyPem) throws Exception {
        RSAPublicKey devicePub = parseDevicePublicKey(devicePublicKeyPem);
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        KeyPair rootPair = gen.generateKeyPair();
        KeyPair hostPair = gen.generateKeyPair();

        Calendar cal = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
        cal.add(Calendar.DAY_OF_YEAR, -7); // tolerate TV clock drift
        Date notBefore = cal.getTime();
        cal.add(Calendar.DAY_OF_YEAR, 7);
        cal.add(Calendar.YEAR, 10);
        Date notAfter = cal.getTime();

        byte[] rootSki = subjectKeyId((RSAPublicKey) rootPair.getPublic());
        byte[] rootDer = buildCert(1, "GnoixPair Root CA", "GnoixPair Root CA",
                (RSAPublicKey) rootPair.getPublic(), notBefore, notAfter,
                rootPair.getPrivate(), true, rootSki, null, true);
        byte[] hostDer = buildCert(2, "GnoixPair Root CA", "GnoixPair Host",
                (RSAPublicKey) hostPair.getPublic(), notBefore, notAfter,
                rootPair.getPrivate(), false, subjectKeyId((RSAPublicKey) hostPair.getPublic()), rootSki, false);
        byte[] deviceDer = buildCert(3, "GnoixPair Root CA", "iOS Device",
                devicePub, notBefore, notAfter,
                rootPair.getPrivate(), false, subjectKeyId(devicePub), rootSki, false);

        Bundle b = new Bundle();
        b.rootCertPem = pem("CERTIFICATE", rootDer);
        b.rootKeyPem = pem("RSA PRIVATE KEY", pkcs1PrivateKey((RSAPrivateCrtKey) rootPair.getPrivate()));
        b.hostCertPem = pem("CERTIFICATE", hostDer);
        b.hostKeyPem = pem("RSA PRIVATE KEY", pkcs1PrivateKey((RSAPrivateCrtKey) hostPair.getPrivate()));
        b.deviceCertPem = pem("CERTIFICATE", deviceDer);
        b.hostPrivateKey = hostPair.getPrivate();
        b.hostCertDer = hostDer;
        return b;
    }

    // ---------- certificate construction ----------

    private static byte[] buildCert(int serial, String issuerCn, String subjectCn,
                                    RSAPublicKey subjectPub, Date notBefore, Date notAfter,
                                    PrivateKey signer, boolean isCa,
                                    byte[] ski, byte[] aki, boolean isRoot) throws Exception {
        ByteArrayOutputStream tbs = new ByteArrayOutputStream();
        // version [0] EXPLICIT INTEGER 2 (v3)
        tbs.write(tagged(0xA0, integer(BigInteger.valueOf(2))));
        tbs.write(integer(BigInteger.valueOf(serial)));
        tbs.write(sha256RsaAlgId());
        tbs.write(name(issuerCn));
        tbs.write(sequence(concat(certTime(notBefore), certTime(notAfter))));
        tbs.write(name(subjectCn));
        tbs.write(subjectPublicKeyInfo(subjectPub));

        ByteArrayOutputStream exts = new ByteArrayOutputStream();
        // basicConstraints
        byte[] bcValue = isCa
                ? sequence(concat(new byte[]{0x01, 0x01, (byte) 0xFF}))
                : sequence(new byte[0]);
        exts.write(extension(new int[]{2, 5, 29, 19}, true, bcValue));
        // keyUsage: root = digitalSignature|keyCertSign|cRLSign (bits 0,5,6 -> 0x86, unused 1)
        //           leaf = digitalSignature|keyEncipherment (bits 0,2 -> 0xA0, unused 5)
        byte[] ku = isRoot
                ? new byte[]{0x03, 0x02, 0x01, (byte) 0x86}
                : new byte[]{0x03, 0x02, 0x05, (byte) 0xA0};
        exts.write(extension(new int[]{2, 5, 29, 15}, true, ku));
        if (!isRoot) {
            // extKeyUsage: serverAuth + clientAuth
            byte[] eku = sequence(concat(
                    oid(new int[]{1, 3, 6, 1, 5, 5, 7, 3, 1}),
                    oid(new int[]{1, 3, 6, 1, 5, 5, 7, 3, 2})));
            exts.write(extension(new int[]{2, 5, 29, 37}, false, eku));
        }
        // subjectKeyIdentifier
        exts.write(extension(new int[]{2, 5, 29, 14}, false, octetString(ski)));
        if (aki != null) {
            // authorityKeyIdentifier: [0] keyIdentifier
            byte[] akiValue = sequence(tagged(0x80, aki));
            exts.write(extension(new int[]{2, 5, 29, 35}, false, akiValue));
        }
        tbs.write(tagged(0xA3, sequence(exts.toByteArray())));
        byte[] tbsBytes = sequence(tbs.toByteArray());

        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(signer);
        sig.update(tbsBytes);
        byte[] signature = sig.sign();

        ByteArrayOutputStream cert = new ByteArrayOutputStream();
        cert.write(tbsBytes);
        cert.write(sha256RsaAlgId());
        cert.write(bitString(signature));
        return sequence(cert.toByteArray());
    }

    private static byte[] extension(int[] oidArcs, boolean critical, byte[] valueDer) throws Exception {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(oid(oidArcs));
        if (critical) body.write(new byte[]{0x01, 0x01, (byte) 0xFF});
        body.write(octetString(valueDer));
        return sequence(body.toByteArray());
    }

    private static byte[] name(String cn) throws Exception {
        byte[] atv = sequence(concat(oid(new int[]{2, 5, 4, 3}), utf8String(cn)));
        return sequence(set(atv));
    }

    private static byte[] subjectPublicKeyInfo(RSAPublicKey pub) throws Exception {
        return sequence(concat(rsaAlgId(), bitString(pkcs1PublicKey(pub))));
    }

    private static byte[] pkcs1PublicKey(RSAPublicKey pub) throws Exception {
        return sequence(concat(integer(pub.getModulus()), integer(pub.getPublicExponent())));
    }

    private static byte[] pkcs1PrivateKey(RSAPrivateCrtKey key) throws Exception {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(integer(BigInteger.ZERO));
        body.write(integer(key.getModulus()));
        body.write(integer(key.getPublicExponent()));
        body.write(integer(key.getPrivateExponent()));
        body.write(integer(key.getPrimeP()));
        body.write(integer(key.getPrimeQ()));
        body.write(integer(key.getPrimeExponentP()));
        body.write(integer(key.getPrimeExponentQ()));
        body.write(integer(key.getCrtCoefficient()));
        return sequence(body.toByteArray());
    }

    private static byte[] subjectKeyId(RSAPublicKey pub) throws Exception {
        return MessageDigest.getInstance("SHA-1").digest(pkcs1PublicKey(pub));
    }

    // ---------- device public key parsing ----------

    static RSAPublicKey parseDevicePublicKey(byte[] pemBytes) throws Exception {
        String text = new String(pemBytes, StandardCharsets.UTF_8);
        String b64 = text.replaceAll("-----BEGIN [^-]+-----", "")
                .replaceAll("-----END [^-]+-----", "")
                .replaceAll("\\s", "");
        byte[] der = Base64.decode(b64, Base64.DEFAULT);
        // Try SubjectPublicKeyInfo first
        try {
            PublicKey pub = KeyFactory.getInstance("RSA")
                    .generatePublic(new X509EncodedKeySpec(der));
            if (pub instanceof RSAPublicKey) return (RSAPublicKey) pub;
        } catch (Exception ignored) {}
        // PKCS#1 RSAPublicKey ::= SEQUENCE { modulus, publicExponent }
        DerReader seq = new DerReader(der).readSequence();
        BigInteger modulus = seq.readInteger();
        BigInteger exponent = seq.readInteger();
        return (RSAPublicKey) KeyFactory.getInstance("RSA")
                .generatePublic(new RSAPublicKeySpec(modulus, exponent));
    }

    /** Tiny DER reader, just enough for PKCS#1 public keys. */
    private static final class DerReader {
        private final byte[] buf;
        private int pos;
        DerReader(byte[] buf) { this.buf = buf; }
        DerReader readSequence() throws Exception {
            if (pos >= buf.length) throw new IllegalArgumentException("truncated DER");
            int tag = buf[pos++] & 0xFF;
            if (tag != 0x30) throw new IllegalArgumentException("expected SEQUENCE, got " + tag);
            int len = readLength();
            if (len < 0 || pos + len > buf.length) throw new IllegalArgumentException("truncated DER");
            byte[] inner = new byte[len];
            System.arraycopy(buf, pos, inner, 0, len);
            pos += len;
            return new DerReader(inner);
        }
        BigInteger readInteger() throws Exception {
            if (pos >= buf.length) throw new IllegalArgumentException("truncated DER");
            int tag = buf[pos++] & 0xFF;
            if (tag != 0x02) throw new IllegalArgumentException("expected INTEGER, got " + tag);
            int len = readLength();
            if (len < 0 || pos + len > buf.length) throw new IllegalArgumentException("truncated DER");
            byte[] bytes = new byte[len];
            System.arraycopy(buf, pos, bytes, 0, len);
            pos += len;
            return new BigInteger(bytes);
        }
        private int readLength() {
            if (pos >= buf.length) throw new IllegalArgumentException("truncated DER");
            int first = buf[pos++] & 0xFF;
            if (first < 0x80) return first;
            int count = first & 0x7F;
            if (count == 0 || count > 4 || pos + count > buf.length) {
                throw new IllegalArgumentException("truncated DER");
            }
            int len = 0;
            for (int i = 0; i < count; i++) len = (len << 8) | (buf[pos++] & 0xFF);
            return len;
        }
    }

    // ---------- DER encoding primitives ----------

    private static byte[] tlv(int tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        writeLength(out, content.length);
        out.write(content, 0, content.length);
        return out.toByteArray();
    }

    private static void writeLength(ByteArrayOutputStream out, int len) {
        if (len < 0x80) {
            out.write(len);
        } else if (len <= 0xFF) {
            out.write(0x81); out.write(len);
        } else if (len <= 0xFFFF) {
            out.write(0x82); out.write(len >> 8); out.write(len);
        } else {
            out.write(0x83); out.write(len >> 16); out.write(len >> 8); out.write(len);
        }
    }

    private static byte[] sequence(byte[] content) { return tlv(0x30, content); }
    private static byte[] set(byte[] content) { return tlv(0x31, content); }
    private static byte[] octetString(byte[] content) { return tlv(0x04, content); }
    private static byte[] tagged(int tag, byte[] content) { return tlv(tag, content); }

    private static byte[] integer(BigInteger value) {
        return tlv(0x02, value.toByteArray());
    }

    private static byte[] bitString(byte[] content) {
        byte[] withUnused = new byte[content.length + 1];
        withUnused[0] = 0;
        System.arraycopy(content, 0, withUnused, 1, content.length);
        return tlv(0x03, withUnused);
    }

    private static byte[] utf8String(String s) {
        return tlv(0x0C, s.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] certTime(Date date) {
        Calendar cal = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
        cal.setTime(date);
        int year = cal.get(Calendar.YEAR);
        if (year >= 1950 && year <= 2049) {
            SimpleDateFormat fmt = new SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US);
            fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
            return tlv(0x17, fmt.format(date).getBytes(StandardCharsets.US_ASCII));
        }
        SimpleDateFormat fmt = new SimpleDateFormat("yyyyMMddHHmmss'Z'", Locale.US);
        fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
        return tlv(0x18, fmt.format(date).getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] oid(int[] arcs) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(arcs[0] * 40 + arcs[1]);
        for (int i = 2; i < arcs.length; i++) {
            int v = arcs[i];
            if (v == 0) { body.write(0); continue; }
            int[] stack = new int[5];
            int n = 0;
            while (v > 0) { stack[n++] = v & 0x7F; v >>= 7; }
            for (int j = n - 1; j >= 0; j--) {
                body.write(stack[j] | (j > 0 ? 0x80 : 0));
            }
        }
        return tlv(0x06, body.toByteArray());
    }

    private static byte[] sha256RsaAlgId() {
        return sequence(concat(oid(new int[]{1, 2, 840, 113549, 1, 1, 11}), new byte[]{0x05, 0x00}));
    }

    private static byte[] rsaAlgId() {
        return sequence(concat(oid(new int[]{1, 2, 840, 113549, 1, 1, 1}), new byte[]{0x05, 0x00}));
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] p : parts) out.write(p, 0, p.length);
        return out.toByteArray();
    }

    private static byte[] pem(String type, byte[] der) {
        String b64 = Base64.encodeToString(der, Base64.NO_WRAP);
        StringBuilder sb = new StringBuilder();
        sb.append("-----BEGIN ").append(type).append("-----\n");
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(b64.length(), i + 64)).append('\n');
        }
        sb.append("-----END ").append(type).append("-----\n");
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }
}
