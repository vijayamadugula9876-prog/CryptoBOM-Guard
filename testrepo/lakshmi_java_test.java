// SHA-1 comment test
import javax.crypto.Cipher;
import java.security.MessageDigest;

public class LakshmiJavaTest {
    public static void main(String[] args) throws Exception {
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        Cipher desCipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        Cipher rc4Cipher = Cipher.getInstance("RC4");
    }
}
// MessageDigest.getInstance("SHA-1");
