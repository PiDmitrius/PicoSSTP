package ru.deem.picosstp;

import android.animation.Animator;
import android.animation.AnimatorListenerAdapter;
import android.animation.TimeInterpolator;
import android.animation.ValueAnimator;
import android.view.View;
import android.view.ViewGroup;
import android.view.animation.LinearInterpolator;
import android.view.animation.PathInterpolator;

/**
 * The app's few motions: things come in decelerating and leave accelerating, without overshoot. A new
 * motion of a view's height takes over from the one running, from the height shown at that moment.
 */
final class Motion {
    static final TimeInterpolator ENTER = new PathInterpolator(0.2f, 0, 0, 1);
    static final TimeInterpolator EXIT = new PathInterpolator(0.4f, 0, 1, 1);
    static final TimeInterpolator LINEAR = new LinearInterpolator();

    private Motion() {
    }

    /** Grows a view to its natural height, from what is shown now; waits for its parent's width. */
    static void expand(View view, long duration) {
        View parent = (View) view.getParent();
        if (parent.getWidth() == 0) {
            parent.addOnLayoutChangeListener(new View.OnLayoutChangeListener() {
                @Override
                public void onLayoutChange(View v, int l, int t, int r, int b, int ol, int ot, int or, int ob) {
                    parent.removeOnLayoutChangeListener(this);
                    parent.post(() -> expand(view, duration));
                }
            });
            return;
        }
        int from = view.getVisibility() == View.VISIBLE ? view.getHeight() : 0;
        view.measure(View.MeasureSpec.makeMeasureSpec(parent.getWidth() - parent.getPaddingLeft()
                        - parent.getPaddingRight(), View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED));
        view.setVisibility(View.VISIBLE);
        resize(view, from, view.getMeasuredHeight(), duration, ENTER, null);
    }

    /** Shrinks a view from what is shown now to no height, then hides it and runs the action. */
    static void collapse(View view, long duration, Runnable then) {
        resize(view, view.getHeight(), 0, duration, EXIT, () -> {
            view.setVisibility(View.GONE);
            if (then != null) {
                then.run();
            }
        });
    }

    private static void resize(View view, int from, int to, long duration, TimeInterpolator interpolator,
            Runnable then) {
        Animator running = (Animator) view.getTag(R.id.height_animator);
        if (running != null) {
            running.cancel();
        }
        ViewGroup.LayoutParams params = view.getLayoutParams();
        params.height = from;
        view.setLayoutParams(params);
        ValueAnimator animator = ValueAnimator.ofInt(from, to).setDuration(duration);
        animator.setInterpolator(interpolator);
        animator.addUpdateListener(a -> {
            params.height = (int) a.getAnimatedValue();
            view.setLayoutParams(params);
        });
        animator.addListener(new AnimatorListenerAdapter() {
            private boolean cancelled;

            @Override
            public void onAnimationCancel(Animator a) {
                cancelled = true;
            }

            @Override
            public void onAnimationEnd(Animator a) {
                if (cancelled) {
                    return;
                }
                view.setTag(R.id.height_animator, null);
                params.height = ViewGroup.LayoutParams.WRAP_CONTENT;
                view.setLayoutParams(params);
                if (then != null) {
                    then.run();
                }
            }
        });
        view.setTag(R.id.height_animator, animator);
        animator.start();
    }
}
