package com.studyleague.app;

import android.accounts.AccountManager;
import android.content.Intent;
import android.net.Uri;
import android.util.Base64;
import androidx.activity.result.ActivityResult;
import com.getcapacitor.*;
import com.getcapacitor.annotation.ActivityCallback;
import com.getcapacitor.annotation.CapacitorPlugin;
import java.io.*;
import java.net.*;
import java.security.*;
import java.util.Scanner;
import org.json.JSONObject;

@CapacitorPlugin(name = "GoogleLogin")
public class GoogleLoginPlugin extends Plugin {
    // Dán OAuth Client ID (loại Android) vào đây để bật đăng nhập qua trình duyệt.
    static final String CLIENT_ID = "";
    private String verifier, state, webCall;

    /* Hộp chọn tài khoản Google của Android. */
    @PluginMethod
    public void pick(PluginCall call) {
        try {
            Intent i = AccountManager.newChooseAccountIntent(null, null, new String[]{"com.google"}, null, null, null, null);
            startActivityForResult(call, i, "picked");
        } catch (Exception e) { call.reject("NO_PICKER"); }
    }

    @ActivityCallback
    private void picked(PluginCall call, ActivityResult r) {
        if (call == null) return;
        Intent d = r.getData();
        String email = d == null ? null : d.getStringExtra(AccountManager.KEY_ACCOUNT_NAME);
        if (email == null) call.reject("CANCELED");
        else call.resolve(new JSObject().put("email", email));
    }

    private static String b64(byte[] b) { return Base64.encodeToString(b, Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP); }
    private static String random() { byte[] b = new byte[32]; new SecureRandom().nextBytes(b); return b64(b); }
    private static String redirect() { return "com.googleusercontent.apps." + CLIENT_ID.replace(".apps.googleusercontent.com", "") + ":/oauth2redirect"; }

    /* Đăng nhập trên trình duyệt mặc định (OAuth + PKCE). */
    @PluginMethod
    public void web(PluginCall call) {
        if (CLIENT_ID.isEmpty()) { call.reject("NO_CLIENT_ID"); return; }
        try {
            verifier = random(); state = random();
            String challenge = b64(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes("US-ASCII")));
            Uri u = Uri.parse("https://accounts.google.com/o/oauth2/v2/auth").buildUpon()
                .appendQueryParameter("client_id", CLIENT_ID).appendQueryParameter("redirect_uri", redirect())
                .appendQueryParameter("response_type", "code").appendQueryParameter("scope", "openid email")
                .appendQueryParameter("prompt", "select_account").appendQueryParameter("state", state)
                .appendQueryParameter("code_challenge", challenge).appendQueryParameter("code_challenge_method", "S256").build();
            getActivity().startActivity(new Intent(Intent.ACTION_VIEW, u));
            call.setKeepAlive(true); getBridge().saveCall(call); webCall = call.getCallbackId();
        } catch (Exception e) { call.reject("NO_BROWSER"); }
    }

    @Override
    protected void handleOnNewIntent(Intent intent) {
        Uri u = intent.getData();
        if (CLIENT_ID.isEmpty() || webCall == null || u == null || !u.toString().startsWith(redirect())) return;
        PluginCall call = getBridge().getSavedCall(webCall);
        if (call == null) return;
        String code = u.getQueryParameter("code");
        if (code == null || !state.equals(u.getQueryParameter("state"))) { done(call, null); return; }
        new Thread(() -> {
            try {
                HttpURLConnection c = (HttpURLConnection) new URL("https://oauth2.googleapis.com/token").openConnection();
                c.setDoOutput(true);
                String body = "grant_type=authorization_code&code=" + URLEncoder.encode(code, "UTF-8") + "&client_id=" + CLIENT_ID
                    + "&code_verifier=" + verifier + "&redirect_uri=" + URLEncoder.encode(redirect(), "UTF-8");
                try (OutputStream o = c.getOutputStream()) { o.write(body.getBytes("UTF-8")); }
                String json = new Scanner(c.getInputStream(), "UTF-8").useDelimiter("\\A").next();
                String part = new JSONObject(json).getString("id_token").split("\\.")[1];
                done(call, new JSONObject(new String(Base64.decode(part, Base64.URL_SAFE), "UTF-8")).getString("email"));
            } catch (Exception e) { done(call, null); }
        }).start();
    }

    private void done(PluginCall call, String email) {
        if (email == null) call.reject("FAILED"); else call.resolve(new JSObject().put("email", email));
        getBridge().releaseCall(call); webCall = null;
    }
}
