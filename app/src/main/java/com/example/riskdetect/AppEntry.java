package com.example.riskdetect;

import android.content.Intent;
import android.graphics.drawable.Drawable;

import java.util.Locale;

// Immutable row model produced by MainActivity's PackageManager query.
final class AppEntry {
    final String label;
    final String packageName;
    final int uid;
    final Drawable icon;
    final Intent launchIntent;
    private final String normalizedLabel; // lower-cased for case-insensitive search

    AppEntry(String label, String packageName, int uid, Drawable icon, Intent launchIntent) {
        this.label = label;
        this.packageName = packageName;
        this.uid = uid;
        this.icon = icon;
        this.launchIntent = launchIntent;
        this.normalizedLabel = label.toLowerCase(Locale.ROOT);
    }

    // The caller passes an already trimmed/lower-cased query.
    boolean matches(String query) {
        return normalizedLabel.contains(query)
                || packageName.toLowerCase(Locale.ROOT).contains(query);
    }
}
