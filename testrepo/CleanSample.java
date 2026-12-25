import java.security.MessageDigest;

public class CleanSample {
    public static void main(String[] args) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] result = digest.digest("CryptoBOM-Guard".getBytes());
        System.out.println(result.length);
    }
}
