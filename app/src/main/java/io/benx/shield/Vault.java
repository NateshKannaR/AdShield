package io.benx.shield;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Base64;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;

/** Domain history only. Never persist a cleartext name if the key is unavailable. */
final class Vault {
  private static final String ALIAS = "benx.dns.history";
  private static SecretKey cached;

  private static synchronized SecretKey key() throws Exception {
    if (cached != null) return cached;
    KeyStore store = KeyStore.getInstance("AndroidKeyStore");
    store.load(null);
    cached = (SecretKey) store.getKey(ALIAS, null);
    if (cached == null) {
      KeyGenerator g = KeyGenerator.getInstance("AES", "AndroidKeyStore");
      g.init(
          new KeyGenParameterSpec.Builder(
                  ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
              .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
              .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
              .build());
      cached = g.generateKey();
    }
    return cached;
  }

  static String seal(String host) throws Exception {
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
    c.init(Cipher.ENCRYPT_MODE, key());
    return Base64.getEncoder().encodeToString(c.getIV())
        + "."
        + Base64.getEncoder().encodeToString(c.doFinal(host.getBytes(StandardCharsets.UTF_8)));
  }

  static String open(String text) throws Exception {
    String[] parts = text.split("\\.", 2);
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
    c.init(
        Cipher.DECRYPT_MODE,
        key(),
        new GCMParameterSpec(128, Base64.getDecoder().decode(parts[0])));
    return new String(c.doFinal(Base64.getDecoder().decode(parts[1])), StandardCharsets.UTF_8);
  }
}
