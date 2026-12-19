import javax.crypto.Cipher;
import java.security.MessageDigest;
public class SampleVulnerable {
    public static void main(String[] args) throws Exception {).
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        Cipher desCipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        Cipher rc4Cipher = Cipher.getInstance("RC4");
        System.out.println("Initialized legacy ciphers for testing");
    }
}
