package ru.deem.picosstp;

import android.animation.ValueAnimator;
import android.app.Activity;
import android.app.Dialog;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;

/**
 * A panel that slides up from the bottom edge over a dimming screen and slides back down when closed, by its
 * buttons, Back or a tap outside. The layout's root is the panel (id sheet); its background reaches the bottom
 * edge and its content stays above the navigation bar.
 */
final class Sheet extends Dialog {
    private final View panel;
    private final float dim;
    private float shownDim;
    private ValueAnimator dimming;
    private boolean closing;

    /** The dim continues from startDim, what a panel this one replaces showed when it went. */
    Sheet(Activity activity, int layout, float startDim) {
        super(activity, R.style.SheetTheme);
        setContentView(layout);
        panel = findViewById(R.id.sheet);
        int bottom = panel.getPaddingBottom();
        panel.setOnApplyWindowInsetsListener((view, insets) -> {
            view.setPadding(view.getPaddingLeft(), view.getPaddingTop(), view.getPaddingRight(),
                    bottom + insets.getSystemWindowInsetBottom());
            return insets;
        });
        Window window = getWindow();
        window.setLayout(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        window.setGravity(Gravity.BOTTOM);
        TypedValue value = new TypedValue();
        activity.getResources().getValue(R.dimen.dim, value, true);
        dim = value.getFloat();
        setDim(startDim);
        setCanceledOnTouchOutside(true);
        // Laid out even while another window covers it, so the panel is never left invisible.
        panel.addOnLayoutChangeListener(new View.OnLayoutChangeListener() {
            @Override
            public void onLayoutChange(View view, int left, int top, int right, int bottom, int oldLeft, int oldTop,
                    int oldRight, int oldBottom) {
                panel.removeOnLayoutChangeListener(this);
                panel.setTranslationY(bottom - top);
                panel.animate().translationY(0).setDuration(240).setInterpolator(Motion.ENTER);
                fade(dim, 240, Motion.ENTER);
            }
        });
    }

    /** Slides the panel out and dismisses it; further calls do nothing. */
    void close() {
        if (closing) {
            return;
        }
        closing = true;
        panel.animate().cancel();
        panel.animate().translationY(panel.getHeight()).setDuration(180).setInterpolator(Motion.EXIT)
                .withEndAction(this::dismiss);
        fade(0, 180, Motion.EXIT);
    }

    /** Removes the panel at once for one that takes its place; returns the dim shown at this moment. */
    float replace() {
        panel.animate().cancel();
        if (dimming != null) {
            dimming.cancel();
        }
        dismiss();
        return shownDim;
    }

    @Override
    public void cancel() {
        close();
    }

    private void fade(float to, long duration, android.animation.TimeInterpolator interpolator) {
        if (dimming != null) {
            dimming.cancel();
        }
        dimming = ValueAnimator.ofFloat(shownDim, to).setDuration(duration);
        dimming.setInterpolator(interpolator);
        dimming.addUpdateListener(a -> setDim((float) a.getAnimatedValue()));
        dimming.start();
    }

    private void setDim(float amount) {
        shownDim = amount;
        getWindow().setDimAmount(amount);
    }
}
