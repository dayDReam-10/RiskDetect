package com.example.riskdetect;

import android.animation.Animator;
import android.animation.AnimatorListenerAdapter;
import android.animation.ValueAnimator;
import android.app.Activity;
import android.content.Intent;
import android.graphics.Typeface;
import android.os.Bundle;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.animation.AccelerateDecelerateInterpolator;
import android.view.animation.DecelerateInterpolator;
import android.view.animation.LinearInterpolator;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.List;

// Custom launch screen, shown before MainActivity. The artwork fades in, the
// word "RiskDetect" fades left-to-right, the word moves to the top-left while the
// artwork fades out, then the activity switches to the application list.
public class SplashActivity extends Activity {
    private static final long REVEAL_DURATION_MS = 950L;   // left-to-right word fade
    private static final long START_DELAY_MS = 700L;       // wait before revealing the word
    private static final long IMAGE_FADE_IN_MS = 700L;     // artwork alpha 0 -> 1
    private static final long IMAGE_FADE_OUT_MS = 800L;    // artwork alpha 1 -> 0
    private static final long MOVE_DURATION_MS = 800L;     // title to top-left corner
    private static final float REVEAL_OVERLAP = 4.0f;

    // One TextView per character lets each letter have its own alpha while a
    // single LinearLayout is moved afterward.
    private final List<TextView> titleLetters = new ArrayList<>();
    private View root;
    private ImageView artwork;
    private LinearLayout titleGroup;
    private ValueAnimator revealAnimator;
    private boolean started;
    private boolean navigated;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_splash);

        root = findViewById(R.id.splash_root);
        artwork = findViewById(R.id.splash_art);
        titleGroup = findViewById(R.id.splash_title);

        buildTitle();
        // Start fully transparent in the XML view's first frame, then fade in
        // from prepareAndStart so the artwork never appears abruptly.
        artwork.setAlpha(0f);
        artwork.setTranslationY(-dp(84));
        // Layout bounds are needed to place the title under the artwork and to
        // compute its final translation to the upper-left corner.
        root.post(this::prepareAndStart);
    }

    // Creates the word as individual TextViews, initially invisible.
    private void buildTitle() {
        titleGroup.removeAllViews();
        titleGroup.setGravity(Gravity.CENTER);
        String title = getString(R.string.app_name);
        float size = TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_SP, 28f, getResources().getDisplayMetrics());

        for (int i = 0; i < title.length(); i++) {
            TextView letter = new TextView(this);
            letter.setText(String.valueOf(title.charAt(i)));
            letter.setTextColor(getColor(R.color.text_primary));
            letter.setTextSize(TypedValue.COMPLEX_UNIT_PX, size);
            letter.setTypeface(Typeface.DEFAULT_BOLD);
            letter.setIncludeFontPadding(false);
            letter.setAlpha(0f);
            titleGroup.addView(letter, new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));
            titleLetters.add(letter);
        }
    }

    // Runs after the first layout pass. It places the title under the artwork,
    // fades the artwork in, then starts the delayed per-letter reveal.
    private void prepareAndStart() {
        if (started || isFinishing() || isDestroyed()) {
            return;
        }
        started = true;

        // Place the word just below the artwork while it is still centered on screen.
        float artworkBottom = artwork.getTop() + artwork.getHeight() + artwork.getTranslationY();
        titleGroup.setTranslationY(artworkBottom + dp(26) - titleGroup.getTop());

        // Final corner position relative to the root content area. Subtracting
        // getLeft()/getTop() converts an absolute target into translation values.
        final float targetX = dp(20) - titleGroup.getLeft();
        final float targetY = dp(24) - titleGroup.getTop();

        // Native property animation: alpha is the only image transition.
        artwork.animate()
                .alpha(1f)
                .setDuration(IMAGE_FADE_IN_MS)
                .setInterpolator(new DecelerateInterpolator(1.4f))
                .start();

        // A moving reveal front sweeps across the letters. Each letter fades over
        // REVEAL_OVERLAP positions instead of switching on abruptly; the total
        // animation lasts REVEAL_DURATION_MS and starts after START_DELAY_MS.
        revealAnimator = ValueAnimator.ofFloat(0f, 1f);
        revealAnimator.setDuration(REVEAL_DURATION_MS);
        revealAnimator.setStartDelay(START_DELAY_MS);
        revealAnimator.setInterpolator(new LinearInterpolator());
        revealAnimator.addUpdateListener(animation -> {
            float progress = (float) animation.getAnimatedValue();
            float position = progress * (titleLetters.size() + REVEAL_OVERLAP);
            for (int i = 0; i < titleLetters.size(); i++) {
                float alpha = (position - i) / REVEAL_OVERLAP;
                alpha = Math.max(0f, Math.min(1f, alpha));
                titleLetters.get(i).setAlpha(alpha);
            }
        });
        revealAnimator.addListener(new AnimatorListenerAdapter() {
            @Override
            public void onAnimationEnd(Animator animation) {
                if (!isFinishing() && !isDestroyed()) {
                    moveTitleToCorner(targetX, targetY);
                }
            }
        });
        revealAnimator.start();
    }

    // After the word is fully visible, move it to the top-left while the artwork
    // fades out via alpha. Completion starts MainActivity with a cross-fade.
    private void moveTitleToCorner(float targetX, float targetY) {
        artwork.animate()
                .alpha(0f)
                .setDuration(IMAGE_FADE_OUT_MS)
                .setInterpolator(new AccelerateDecelerateInterpolator())
                .start();

        titleGroup.animate()
                .translationX(targetX)
                .translationY(targetY)
                .setDuration(MOVE_DURATION_MS)
                .setInterpolator(new DecelerateInterpolator(1.8f))
                .withEndAction(this::openMain)
                .start();
    }

    // Starts the real UI and removes the splash from the back stack.
    private void openMain() {
        if (navigated || isFinishing() || isDestroyed()) {
            return;
        }
        navigated = true;
        startActivity(new Intent(this, MainActivity.class));
        overridePendingTransition(android.R.anim.fade_in, android.R.anim.fade_out);
        finish();
    }

    private float dp(float value) {
        return TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, value, getResources().getDisplayMetrics());
    }

    @Override
    protected void onDestroy() {
        // Avoid leaking animator callbacks into a finishing activity. openMain()
        // already sets navigated before finish, so cancel cannot navigate twice.
        if (revealAnimator != null) {
            revealAnimator.cancel();
        }
        if (titleGroup != null) {
            titleGroup.animate().cancel();
        }
        if (artwork != null) {
            artwork.animate().cancel();
        }
        super.onDestroy();
    }
}
