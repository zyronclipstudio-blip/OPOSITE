package com.oposite.lab;
import android.app.Activity;
import android.os.Bundle;
import android.webkit.WebView;
import android.webkit.JavascriptInterface;
public class MainActivity extends Activity {
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        WebView view = new WebView(this);
        view.getSettings().setJavaScriptEnabled(true);
        view.addJavascriptInterface(new Object() {
            @JavascriptInterface public String readSecret() { return "fixture-only"; }
        }, "Bridge");
        setContentView(view);
    }
}
