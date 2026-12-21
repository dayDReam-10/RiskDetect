package com.example.riskdetect;

import android.animation.Animator;
import android.animation.AnimatorListenerAdapter;
import android.animation.ValueAnimator;
import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.graphics.Canvas;
import android.os.Bundle;
import android.util.AttributeSet;
import android.util.TypedValue;
import android.view.View;
import android.view.animation.AccelerateDecelerateInterpolator;
import android.view.animation.DecelerateInterpolator;
import android.view.animation.LinearInterpolator;
import android.widget.ImageView;
import android.widget.TextView;

// Launch screen: artwork fades in, the title is revealed left-to-right, then the
// title glides to the exact position of MainActivity's header title.
public class SplashActivity extends Activity {
    private static final long REVEAL_DURATION_MS = 950L;
    private static final long START_DELAY_MS = 700L;
    private static final long IMAGE_FADE_IN_MS = 700L;
    private static final long IMAGE_FADE_OUT_MS = 800L;
    private static final long MOVE_DURATION_MS = 800L;

    private View root;
    private ImageView artwork;
    private RevealTextView title;
    private ValueAnimator revealAnimator;
    private boolean started;
    private boolean navigated;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_splash);

        root = findViewById(R.id.splash_root);
        artwork = findViewById(R.id.splash_art);
        title = findViewById(R.id.splash_title);
        title.setReveal(0f);

        artwork.setAlpha(0f);
        artwork.setTranslationY(-dp(84));
        root.post(this::prepareAndStart);
    }

    private void prepareAndStart() {
        if (started || isFinishing() || isDestroyed()) {
            return;
        }
        started = true;

        // Place the word below the centered artwork during the intro.
        float artworkBottom = artwork.getTop() + artwork.getHeight() + artwork.getTranslationY();
        title.setTranslationY(artworkBottom + dp(26) - title.getTop());

        // Final position matches MainActivity exactly: the header uses the same
        // 30sp bold TextView and 22dp start / 16dp top padding.
        final float targetX = dp(22) - title.getLeft();
        final float targetY = dp(16) - title.getTop();

        artwork.animate()
                .alpha(1f)
                .setDuration(IMAGE_FADE_IN_MS)
                .setInterpolator(new DecelerateInterpolator(1.4f))
                .start();

        revealAnimator = ValueAnimator.ofFloat(0f, 1f);
        revealAnimator.setDuration(REVEAL_DURATION_MS);
        revealAnimator.setStartDelay(START_DELAY_MS);
        revealAnimator.setInterpolator(new LinearInterpolator());
        revealAnimator.addUpdateListener(animation ->
                title.setReveal((float) animation.getAnimatedValue()));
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

    private void moveTitleToCorner(float targetX, float targetY) {
        artwork.animate()
                .alpha(0f)
                .setDuration(IMAGE_FADE_OUT_MS)
                .setInterpolator(new AccelerateDecelerateInterpolator())
                .start();

        title.animate()
                .translationX(targetX)
                .translationY(targetY)
                .setDuration(MOVE_DURATION_MS)
                .setInterpolator(new DecelerateInterpolator(1.8f))
                .withEndAction(this::openMain)
                .start();
    }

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
        if (revealAnimator != null) {
            revealAnimator.cancel();
        }
        if (title != null) {
            title.animate().cancel();
        }
        if (artwork != null) {
            artwork.animate().cancel();
        }
        super.onDestroy();
    }

    // A normal TextView with the same styling as the home header, clipped from
    // left to right during the reveal. No per-letter views means the final glyph
    // placement is identical to MainActivity's title.
    public static class RevealTextView extends TextView {
        private float reveal = 1f;

        public RevealTextView(Context context, AttributeSet attrs) {
            super(context, attrs);
        }

        public void setReveal(float value) {
            reveal = Math.max(0f, Math.min(1f, value));
            invalidate();
        }

        @Override
        protected void onDraw(Canvas canvas) {
            if (reveal >= 1f) {
                super.onDraw(canvas);
                return;
            }
            int saved = canvas.save();
            canvas.clipRect(0, 0, getWidth() * reveal, getHeight());
            super.onDraw(canvas);
            canvas.restoreToCount(saved);
        }
    }
}
