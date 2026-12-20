package com.example.riskdetect;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.drawable.Drawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.TextWatcher;
import android.util.Log;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ListView;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import java.text.Collator;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

// Application list screen. PackageManager queries and icon loading run on a
// single background executor; filtering, adapter updates and launching stay on
// the main thread. Tapping a row currently launches that app directly.
public class MainActivity extends Activity {
    private static final String TAG = "RiskDetect";

    private EditText searchInput;
    private Button refreshButton;
    private TextView statusText;
    private TextView emptyText;
    private ProgressBar progressBar;
    private AppListAdapter adapter;

    private ExecutorService executor;
    private Handler mainHandler;
    private List<AppEntry> allApps = Collections.emptyList(); // unfiltered result
    private boolean loading;       // prevents overlapping refresh requests
    private boolean destroyed;     // blocks late background posts after onDestroy
    private int loadGeneration;    // ignores results from an older load operation

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        searchInput = findViewById(R.id.search_input);
        refreshButton = findViewById(R.id.refresh_button);
        statusText = findViewById(R.id.status_text);
        emptyText = findViewById(R.id.empty_text);
        progressBar = findViewById(R.id.progress_bar);
        ListView appList = findViewById(R.id.app_list);

        executor = Executors.newSingleThreadExecutor();
        mainHandler = new Handler(Looper.getMainLooper());
        adapter = new AppListAdapter(this);
        appList.setAdapter(adapter);

        // A row is itself the launch control; there is no separate Start button.
        appList.setOnItemClickListener((parent, view, position, id) -> {
            AppEntry entry = adapter.getItem(position);
            hideKeyboard();
            launchApp(entry);
        });

        refreshButton.setOnClickListener(v -> loadApps());
        // Filtering is cheap enough to run locally after each edit.
        searchInput.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                applyFilter();
            }
        });
        searchInput.setOnEditorActionListener((v, actionId, event) -> {
            if (actionId == EditorInfo.IME_ACTION_SEARCH) {
                hideKeyboard();
                return true;
            }
            return false;
        });

        loadApps();
    }

    // Loads the installed launcher activities without blocking the UI thread.
    // Each call gets a generation number so a destroyed/restarted screen cannot
    // apply an obsolete result.
    private void loadApps() {
        if (loading) {
            return;
        }

        loading = true;
        final int generation = ++loadGeneration;
        refreshButton.setEnabled(false);
        refreshButton.setText(R.string.refreshing);
        progressBar.setVisibility(View.VISIBLE);
        emptyText.setVisibility(View.GONE);
        statusText.setText(R.string.loading_apps);

        executor.execute(() -> {
            List<AppEntry> loaded = null;
            Exception failure = null;
            try {
                loaded = queryLaunchableApps();
            } catch (Exception e) {
                failure = e;
            }

            final List<AppEntry> result = loaded;
            final Exception error = failure;
            mainHandler.post(() -> {
                if (destroyed || generation != loadGeneration) {
                    return;
                }
                loading = false;
                refreshButton.setEnabled(true);
                refreshButton.setText(R.string.refresh);
                progressBar.setVisibility(View.GONE);

                if (error != null) {
                    Log.e(TAG, "Failed to query installed applications", error);
                    statusText.setText(getString(R.string.load_failed, error.getMessage()));
                    emptyText.setText(R.string.empty_no_apps);
                    emptyText.setVisibility(View.VISIBLE);
                    return;
                }

                allApps = result;
                applyFilter();
            });
        });
    }

    // Queries every activity that handles MAIN/LAUNCHER. QUERY_ALL_PACKAGES in the
    // manifest makes the installed app set visible on Android 13. Results are
    // deduplicated by package because one app may expose several launcher entries.
    private List<AppEntry> queryLaunchableApps() {
        PackageManager pm = getPackageManager();
        Intent launcherIntent = new Intent(Intent.ACTION_MAIN);
        launcherIntent.addCategory(Intent.CATEGORY_LAUNCHER);
        List<ResolveInfo> activities = pm.queryIntentActivities(
                launcherIntent, PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL));

        List<AppEntry> apps = new ArrayList<>();
        Set<String> seenPackages = new HashSet<>();
        String ownPackage = getPackageName(); // do not offer the tool itself as target

        for (ResolveInfo resolveInfo : activities) {
            ActivityInfo activityInfo = resolveInfo.activityInfo;
            if (activityInfo == null || activityInfo.applicationInfo == null) {
                continue;
            }
            String packageName = activityInfo.packageName;
            if (ownPackage.equals(packageName) || !seenPackages.add(packageName)) {
                continue;
            }

            Intent launchIntent = pm.getLaunchIntentForPackage(packageName);
            if (launchIntent == null) {
                continue;
            }

            CharSequence rawLabel = activityInfo.applicationInfo.loadLabel(pm);
            String label = rawLabel == null ? packageName : rawLabel.toString();
            Drawable icon = activityInfo.applicationInfo.loadIcon(pm);
            if (icon == null) {
                icon = pm.getDefaultActivityIcon();
            }
            apps.add(new AppEntry(label, packageName, activityInfo.applicationInfo.uid, icon, launchIntent));
        }

        final Collator collator = Collator.getInstance(Locale.getDefault());
        // Locale-aware sorting keeps Chinese labels in pinyin order on this phone.
        Collections.sort(apps, (left, right) -> {
            int result = collator.compare(left.label, right.label);
            return result != 0 ? result : left.packageName.compareTo(right.packageName);
        });
        return apps;
    }

    // Applies the search box to the cached list. match() checks both display name
    // and package name, so typing "com.example.crc" or the localized name works.
    private void applyFilter() {
        String query = searchInput.getText().toString().trim().toLowerCase(Locale.ROOT);
        List<AppEntry> filtered;
        if (query.isEmpty()) {
            filtered = allApps;
        } else {
            filtered = new ArrayList<>();
            for (AppEntry entry : allApps) {
                if (entry.matches(query)) {
                    filtered.add(entry);
                }
            }
        }

        adapter.setItems(filtered);
        if (allApps.isEmpty()) {
            statusText.setText(R.string.status_count_zero);
            emptyText.setText(R.string.empty_no_apps);
            emptyText.setVisibility(View.VISIBLE);
        } else if (filtered.isEmpty()) {
            statusText.setText(getString(R.string.status_filtered, 0, allApps.size()));
            emptyText.setText(R.string.empty_no_match);
            emptyText.setVisibility(View.VISIBLE);
        } else {
            statusText.setText(query.isEmpty()
                    ? getString(R.string.status_count, filtered.size())
                    : getString(R.string.status_filtered, filtered.size(), allApps.size()));
            emptyText.setVisibility(View.GONE);
        }
    }

    // Current behavior is a plain startActivity. This is the hook point where the
    // root helper and spawn gate will be started before sending the Intent.
    private void launchApp(AppEntry entry) {
        try {
            startActivity(new Intent(entry.launchIntent));
        } catch (Exception e) {
            Log.w(TAG, "Unable to launch " + entry.packageName, e);
            Toast.makeText(this, getString(R.string.launch_failed, entry.label), Toast.LENGTH_SHORT).show();
        }
    }

    private void hideKeyboard() {
        InputMethodManager inputMethodManager = getSystemService(InputMethodManager.class);
        if (inputMethodManager != null && searchInput.hasFocus()) {
            inputMethodManager.hideSoftInputFromWindow(searchInput.getWindowToken(), 0);
            searchInput.clearFocus();
        }
    }

    @Override
    protected void onDestroy() {
        // A background query may finish after the Activity is gone; both the flag
        // and the generation increment prevent it from touching destroyed views.
        destroyed = true;
        loadGeneration++;
        mainHandler.removeCallbacksAndMessages(null);
        executor.shutdownNow();
        super.onDestroy();
    }
}
