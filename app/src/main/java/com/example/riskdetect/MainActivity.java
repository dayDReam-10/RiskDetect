package com.example.riskdetect;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.drawable.Drawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.TextWatcher;
import android.util.Log;
import android.util.TypedValue;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewConfiguration;
import android.view.animation.AccelerateInterpolator;
import android.view.animation.DecelerateInterpolator;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.ListView;
import android.widget.ProgressBar;
import android.widget.PopupMenu;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.text.Collator;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

// Task dashboard, app picker, and live report view in one Activity.
public class MainActivity extends Activity {
    private static final String TAG = "RiskDetect";
    private static final int ExportRequest = 1001;
    private static final String GitHubUrl = "https://github.com/dayDReam-10";
    private static final String RepositoryUrl = "https://github.com/dayDReam-10/RiskDetect";

    private View homePanel;
    private View pickerPanel;
    private View reportPanel;
    private View aboutPanel;
    private ImageView navHomeIcon;
    private ImageView navAboutIcon;
    private TextView navHomeLabel;
    private TextView navAboutLabel;
    private View layerNative;
    private View layerJava;
    private View layerSvc;
    private boolean nativeSelected = true;
    private boolean javaSelected = true;
    private boolean svcSelected = true;
    private TextView targetLabel;
    private TextView targetPackage;
    private TextView targetMeta;
    private ImageView targetIcon;
    private Button chooseButton;
    private Button startButton;
    private Button exportButton;
    private TextView reportFilter;
    private TextView gateStatusText;
    private TextView reportSummary;
    private TextView homeReportSummary;
    private TextView reportEmpty;
    private EditText searchInput;
    private Button refreshButton;
    private TextView statusText;
    private TextView emptyText;
    private ProgressBar progressBar;
    private ListView appList;
    private ListView reportList;
    private AppListAdapter adapter;
    private ReportAdapter reportAdapter;

    private ExecutorService executor;
    private ExecutorService gateExecutor;
    private ExecutorService reportExecutor;
    private Handler mainHandler;
    private GateRunner activeRunner;
    private ReportReader reportReader;
    private int currentPage;
    private int transitionSerial;
    private float swipeStartX;
    private float swipeStartY;
    private boolean swipeOwned;
    private boolean gateRunning;
    private boolean destroyed;
    private boolean loading;
    private int loadGeneration;
    private AppEntry selectedEntry;
    private List<AppEntry> allApps = Collections.emptyList();
    private final List<ReportItem> reportItems = new ArrayList<>();
    private final List<ReportItem> filteredReportItems = new ArrayList<>();
    private String reportStatusFilter;
    private static final int FilterAll = 1;
    private static final int FilterDetected = 2;
    private static final int FilterObserved = 3;
    private static final int FilterPassed = 4;
    private String pendingExport;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        homePanel = findViewById(R.id.home_panel);
        pickerPanel = findViewById(R.id.picker_panel);
        reportPanel = findViewById(R.id.report_panel);
        aboutPanel = findViewById(R.id.about_panel);
        navHomeIcon = findViewById(R.id.nav_home_icon);
        navAboutIcon = findViewById(R.id.nav_about_icon);
        navHomeLabel = findViewById(R.id.nav_home_label);
        navAboutLabel = findViewById(R.id.nav_about_label);
        layerNative = findViewById(R.id.layer_native);
        layerJava = findViewById(R.id.layer_java);
        layerSvc = findViewById(R.id.layer_svc);
        targetLabel = findViewById(R.id.target_label);
        targetPackage = findViewById(R.id.target_package);
        targetMeta = findViewById(R.id.target_meta);
        targetIcon = findViewById(R.id.target_icon);
        chooseButton = findViewById(R.id.choose_button);
        startButton = findViewById(R.id.start_button);
        exportButton = findViewById(R.id.export_button);
        reportFilter = findViewById(R.id.report_filter);
        gateStatusText = findViewById(R.id.gate_status);
        reportSummary = findViewById(R.id.report_summary);
        homeReportSummary = findViewById(R.id.home_report_summary);
        reportEmpty = findViewById(R.id.report_empty);
        searchInput = findViewById(R.id.search_input);
        refreshButton = findViewById(R.id.refresh_button);
        statusText = findViewById(R.id.status_text);
        emptyText = findViewById(R.id.empty_text);
        progressBar = findViewById(R.id.progress_bar);
        appList = findViewById(R.id.app_list);
        reportList = findViewById(R.id.report_list);
        ImageView pickerBack = findViewById(R.id.picker_back);
        ImageView reportBack = findViewById(R.id.report_back);
        View homeReportCard = findViewById(R.id.home_report_card);
        View aboutGithub = findViewById(R.id.about_github_button);
        View aboutRepo = findViewById(R.id.about_repo_button);
        TextView githubLink = findViewById(R.id.github_link);

        executor = Executors.newSingleThreadExecutor();
        gateExecutor = Executors.newSingleThreadExecutor();
        reportExecutor = Executors.newSingleThreadExecutor();
        mainHandler = new Handler(Looper.getMainLooper());
        adapter = new AppListAdapter(this);
        appList.setAdapter(adapter);
        reportAdapter = new ReportAdapter(this, filteredReportItems);
        reportList.setAdapter(reportAdapter);
        reportReader = new ReportReader(mainHandler, this::onReport);
        appList.setOnItemClickListener((parent, view, position, id) -> {
            AppEntry entry = adapter.getItem(position);
            hideKeyboard();
            selectedEntry = entry;
            updateTargetCard();
            showHome();
        });
        reportList.setOnItemClickListener((parent, view, position, id) -> reportAdapter.toggle(position));
        reportFilter.setOnClickListener(v -> showReportFilterMenu());
        chooseButton.setOnClickListener(v -> showPicker());
        pickerBack.setOnClickListener(v -> showHome());
        reportBack.setOnClickListener(v -> showHome());
        homeReportCard.setOnClickListener(v -> showReport());
        aboutGithub.setOnClickListener(v -> openUrl(GitHubUrl));
        aboutRepo.setOnClickListener(v -> openUrl(RepositoryUrl));
        layerNative.setOnClickListener(v -> {
            nativeSelected = !nativeSelected;
            updateLayerSelection();
        });
        layerJava.setOnClickListener(v -> {
            javaSelected = !javaSelected;
            updateLayerSelection();
        });
        layerSvc.setOnClickListener(v -> {
            svcSelected = !svcSelected;
            updateLayerSelection();
        });
        startButton.setOnClickListener(v -> {
            if (selectedEntry == null) {
                Toast.makeText(this, R.string.target_empty, Toast.LENGTH_SHORT).show();
            } else {
                startGate(selectedEntry);
            }
        });
        findViewById(R.id.nav_home).setOnClickListener(v -> showHome());
        findViewById(R.id.nav_about).setOnClickListener(v -> showAbout());
        exportButton.setOnClickListener(v -> beginExport());
        githubLink.setOnClickListener(v -> openUrl(GitHubUrl));
        refreshButton.setOnClickListener(v -> loadApps());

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

        updateTargetCard();
        updateLayerSelection();
        updateReportUi();
        showHome();
        loadApps();
    }

    private void setNavigation(boolean homeActive) {
        int active = getColor(R.color.accent);
        int inactive = getColor(R.color.nav_inactive);
        navHomeIcon.setColorFilter(homeActive ? active : inactive);
        navHomeLabel.setTextColor(homeActive ? active : inactive);
        navHomeLabel.setTypeface(null, homeActive ? android.graphics.Typeface.BOLD : android.graphics.Typeface.NORMAL);
        navAboutIcon.setColorFilter(homeActive ? inactive : active);
        navAboutLabel.setTextColor(homeActive ? inactive : active);
        navAboutLabel.setTypeface(null, homeActive ? android.graphics.Typeface.NORMAL : android.graphics.Typeface.BOLD);
    }

    private View panelForPage(int page) {
        if (page == 1) {
            return aboutPanel;
        }
        if (page == 2) {
            return pickerPanel;
        }
        if (page == 3) {
            return reportPanel;
        }
        return homePanel;
    }

    private void transitionTo(int page) {
        View from = panelForPage(currentPage);
        View to = panelForPage(page);
        currentPage = page;
        final View[] panels = {homePanel, pickerPanel, reportPanel, aboutPanel};
        if (from == to) {
            for (View panel : panels) {
                panel.animate().cancel();
                panel.setVisibility(panel == to ? View.VISIBLE : View.GONE);
                panel.setTranslationX(0f);
                panel.setAlpha(1f);
            }
            return;
        }

        final int serial = ++transitionSerial;
        for (View panel : panels) {
            panel.animate().cancel();
            if (panel != from && panel != to) {
                panel.setVisibility(View.GONE);
                panel.setTranslationX(0f);
                panel.setAlpha(1f);
            }
        }
        float width = getResources().getDisplayMetrics().widthPixels;
        int direction = page == 0 ? -1 : 1;
        from.setVisibility(View.VISIBLE);
        from.setTranslationX(0f);
        from.setAlpha(1f);
        to.setVisibility(View.VISIBLE);
        to.setTranslationX(direction > 0 ? width : -width);
        to.setAlpha(0.85f);
        to.animate()
                .translationX(0f)
                .alpha(1f)
                .setDuration(280L)
                .setInterpolator(new DecelerateInterpolator(1.6f))
                .start();
        from.animate()
                .translationX(direction > 0 ? -width * 0.28f : width * 0.28f)
                .alpha(0f)
                .setDuration(260L)
                .setInterpolator(new AccelerateInterpolator())
                .withEndAction(() -> {
                    if (serial == transitionSerial) {
                        from.setVisibility(View.GONE);
                        from.setTranslationX(0f);
                        from.setAlpha(1f);
                    }
                })
                .start();
    }

    private void showHome() {
        transitionTo(0);
        setNavigation(true);
    }

    private void showPicker() {
        transitionTo(2);
        setNavigation(true);
        searchInput.requestFocus();
    }

    private void showReport() {
        updateReportUi();
        transitionTo(3);
        setNavigation(true);
    }

    private void showAbout() {
        transitionTo(1);
        setNavigation(false);
    }

    private float dp(float value) {
        return TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, value, getResources().getDisplayMetrics());
    }

    @Override
    public boolean dispatchTouchEvent(MotionEvent event) {
        int action = event.getActionMasked();
        if (action == MotionEvent.ACTION_DOWN) {
            swipeStartX = event.getX();
            swipeStartY = event.getY();
            swipeOwned = false;
            return super.dispatchTouchEvent(event);
        }
        if (!swipeOwned && action == MotionEvent.ACTION_MOVE) {
            float dx = event.getX() - swipeStartX;
            float dy = event.getY() - swipeStartY;
            int slop = ViewConfiguration.get(this).getScaledTouchSlop();
            if (Math.abs(dx) > slop * 1.5f && Math.abs(dx) > Math.abs(dy) * 1.4f) {
                // Own the gesture early so a button under the finger is cancelled
                // instead of firing a click when the swipe ends.
                MotionEvent cancel = MotionEvent.obtain(event);
                cancel.setAction(MotionEvent.ACTION_CANCEL);
                super.dispatchTouchEvent(cancel);
                cancel.recycle();
                swipeOwned = true;
                return true;
            }
        }
        if (swipeOwned) {
            if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) {
                float dx = event.getX() - swipeStartX;
                swipeOwned = false;
                if (action == MotionEvent.ACTION_UP) {
                    if (dx < -dp(64) && currentPage == 0) {
                        showAbout();
                    } else if (dx > dp(64) && (currentPage == 1 || currentPage == 2 || currentPage == 3)) {
                        showHome();
                    }
                }
            }
            return true;
        }
        return super.dispatchTouchEvent(event);
    }

    private void updateTargetCard() {
        if (selectedEntry == null) {
            targetLabel.setText(R.string.target_empty);
            targetPackage.setText(R.string.target_hint);
            targetMeta.setText("");
            targetIcon.setImageDrawable(null);
            if (!gateRunning) {
                gateStatusText.setText(R.string.gate_idle);
            }
        } else {
            targetLabel.setText(selectedEntry.label);
            targetPackage.setText(selectedEntry.packageName);
            targetMeta.setText(getString(R.string.target_meta, selectedEntry.uid,
                    selectedEntry.processName));
            targetIcon.setImageDrawable(selectedEntry.icon);
            if (!gateRunning) {
                gateStatusText.setText(R.string.gate_ready);
            }
        }
    }

    private void updateLayerSelection() {
        layerNative.setSelected(nativeSelected);
        layerJava.setSelected(javaSelected);
        layerSvc.setSelected(svcSelected);
    }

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

    private List<AppEntry> queryLaunchableApps() {
        PackageManager pm = getPackageManager();
        Intent launcherIntent = new Intent(Intent.ACTION_MAIN);
        launcherIntent.addCategory(Intent.CATEGORY_LAUNCHER);
        List<ResolveInfo> activities = pm.queryIntentActivities(
                launcherIntent, PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL));
        List<AppEntry> apps = new ArrayList<>();
        Set<String> seenPackages = new HashSet<>();
        String ownPackage = getPackageName();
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
            String processName = activityInfo.processName;
            if (processName == null || processName.isEmpty()) {
                processName = activityInfo.applicationInfo.processName;
            }
            if (processName == null || processName.isEmpty()) {
                processName = packageName;
            }
            Drawable icon = activityInfo.applicationInfo.loadIcon(pm);
            if (icon == null) {
                icon = pm.getDefaultActivityIcon();
            }
            apps.add(new AppEntry(label, packageName, processName,
                    activityInfo.applicationInfo.uid, icon, launchIntent));
        }
        final Collator collator = Collator.getInstance(Locale.getDefault());
        Collections.sort(apps, (left, right) -> {
            int result = collator.compare(left.label, right.label);
            return result != 0 ? result : left.packageName.compareTo(right.packageName);
        });
        return apps;
    }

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

    private void startGate(AppEntry entry) {
        if (!nativeSelected && !javaSelected && !svcSelected) {
            gateStatusText.setText(getString(R.string.launch_only, entry.label));
            try {
                startActivity(new Intent(entry.launchIntent));
            } catch (Exception e) {
                Log.w(TAG, "Unable to launch " + entry.packageName, e);
                gateStatusText.setText(getString(R.string.launch_failed, entry.label));
            }
            return;
        }
        AbiSupport.Paths staged = AbiSupport.prepare(this, entry.packageName);
        if (staged.error != null) {
            gateStatusText.setText(staged.error);
            Toast.makeText(this, staged.error, Toast.LENGTH_SHORT).show();
            return;
        }
        File helper = new File(staged.helperPath);
        File agent = new File(staged.agentPath);

        gateRunning = true;
        startButton.setEnabled(false);
        chooseButton.setEnabled(false);
        gateStatusText.setText(getString(R.string.gate_starting, entry.label));
        // Each injection is a fresh report session.
        reportItems.clear();
        updateReportUi();
        if (reportReader != null) {
            reportReader.stop();
        }
        reportReader = new ReportReader(mainHandler, this::onReport);
        reportReader.start(reportExecutor);

        GateRunner runner = new GateRunner(
                entry.packageName, entry.uid, entry.processName,
                helper.getAbsolutePath(), agent.getAbsolutePath(), staged.cleanupPath,
                nativeSelected, javaSelected, svcSelected,
                mainHandler, new GateRunner.Listener() {
                    @Override
                    public void onArmed() {
                        if (destroyed || !gateRunning || activeRunner == null) {
                            return;
                        }
                        gateStatusText.setText(getString(R.string.gate_armed, entry.label));
                        try {
                            startActivity(new Intent(entry.launchIntent));
                        } catch (Exception e) {
                            Log.w(TAG, "Unable to launch " + entry.packageName, e);
                            activeRunner.abort(getString(R.string.launch_failed, entry.label));
                        }
                    }

                    @Override
                    public void onTarget() {
                        if (!destroyed && gateRunning && activeRunner != null) {
                            gateStatusText.setText(R.string.gate_injecting);
                        }
                    }

                    @Override
                    public void onSvcActive() {
                        if (!destroyed && gateRunning && activeRunner != null) {
                            gateStatusText.setText(getString(R.string.gate_svc_active, entry.label));
                        }
                    }

                    @Override
                    public void onFinished(boolean success, String detail) {
                        if (destroyed || !gateRunning || activeRunner == null) {
                            return;
                        }
                        activeRunner = null;
                        gateRunning = false;
                        startButton.setEnabled(true);
                        chooseButton.setEnabled(true);
                        gateStatusText.setText(success
                                ? getString(R.string.gate_success, entry.label)
                                : getString(R.string.gate_failed, entry.label, detail));
                        if (!success) {
                            Toast.makeText(MainActivity.this, gateStatusText.getText(),
                                    Toast.LENGTH_LONG).show();
                        }
                    }
                });
        activeRunner = runner;
        runner.start(gateExecutor);
    }

    private void onReport(ReportItem item) {
        if (destroyed) {
            return;
        }
        for (ReportItem existing : reportItems) {
            if (existing.key().equals(item.key())) {
                existing.mergeFrom(item);
                updateReportUi();
                return;
            }
        }
        reportItems.add(0, item);
        updateReportUi();
    }

    private void updateReportUi() {
        int detected = 0;
        int passed = 0;
        int observed = 0;
        for (ReportItem item : reportItems) {
            if ("Detected".equals(item.status)) {
                ++detected;
            } else if ("Passed".equals(item.status)) {
                ++passed;
            } else {
                ++observed;
            }
        }
        reportSummary.setText(getString(R.string.report_summary, detected, passed, observed));
        homeReportSummary.setText(getString(R.string.report_summary, detected, passed, observed));
        filteredReportItems.clear();
        for (ReportItem item : reportItems) {
            if (reportStatusFilter == null || reportStatusFilter.equals(item.status)) {
                filteredReportItems.add(item);
            }
        }
        reportEmpty.setVisibility(filteredReportItems.isEmpty() ? View.VISIBLE : View.GONE);
        reportEmpty.setText(reportItems.isEmpty() ? R.string.report_empty : R.string.report_empty_filter);
        reportAdapter.notifyDataSetChanged();
    }

    private void showReportFilterMenu() {
        PopupMenu menu = new PopupMenu(this, reportFilter);
        menu.getMenu().add(0, FilterAll, 0, getString(R.string.report_filter_menu_all));
        menu.getMenu().add(0, FilterDetected, 1, getString(R.string.report_filter_menu_detected));
        menu.getMenu().add(0, FilterObserved, 2, getString(R.string.report_filter_menu_observed));
        menu.getMenu().add(0, FilterPassed, 3, getString(R.string.report_filter_menu_passed));
        menu.setOnMenuItemClickListener(item -> {
            switch (item.getItemId()) {
                case FilterDetected:
                    reportStatusFilter = "Detected";
                    reportFilter.setText(R.string.report_filter_detected);
                    break;
                case FilterObserved:
                    reportStatusFilter = "Observed";
                    reportFilter.setText(R.string.report_filter_observed);
                    break;
                case FilterPassed:
                    reportStatusFilter = "Passed";
                    reportFilter.setText(R.string.report_filter_passed);
                    break;
                default:
                    reportStatusFilter = null;
                    reportFilter.setText(R.string.report_filter_all);
                    break;
            }
            updateReportUi();
            return true;
        });
        menu.show();
    }

    private void beginExport() {
        if (reportItems.isEmpty()) {
            Toast.makeText(this, R.string.nothing_export, Toast.LENGTH_SHORT).show();
            return;
        }
        pendingExport = buildReportText();
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("text/markdown");
        intent.putExtra(Intent.EXTRA_TITLE, "RiskDetect-report.md");
        startActivityForResult(intent, ExportRequest);
    }

    private String buildReportText() {
        StringBuilder builder = new StringBuilder();
        builder.append("RiskDetect Report\n")
                .append("by dayDReam\n")
                .append(RepositoryUrl).append("\n\n");
        if (selectedEntry != null) {
            builder.append("Target: ").append(selectedEntry.label).append("\n")
                    .append("Package: ").append(selectedEntry.packageName).append("\n")
                    .append("Process: ").append(selectedEntry.processName).append("\n")
                    .append("UID: ").append(selectedEntry.uid).append("\n");
        }
        builder.append("Exported: ").append(new SimpleDateFormat(
                "yyyy-MM-dd HH:mm:ss", Locale.getDefault()).format(new Date())).append("\n\n");
        for (ReportItem item : reportItems) {
            builder.append('[').append(item.type).append("][").append(item.layer).append("] {location: ")
                    .append(item.location).append("} ").append(item.status)
                    .append(" times: ").append(item.times)
                    .append("\ncheck: ").append(item.operation).append(' ').append(item.path)
                    .append("\nbacktrace:\n");
            if (item.stack.isEmpty()) {
                builder.append("  unavailable\n");
            } else {
                for (int i = 0; i < item.stack.size(); ++i) {
                    builder.append("  #").append(i).append(' ').append(item.stack.get(i)).append('\n');
                }
            }
            builder.append('\n');
        }
        return builder.toString();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != ExportRequest || resultCode != RESULT_OK || data == null ||
                data.getData() == null || pendingExport == null) {
            return;
        }
        Uri uri = data.getData();
        try (OutputStream output = getContentResolver().openOutputStream(uri, "wt")) {
            if (output == null) {
                throw new IllegalStateException("openOutputStream returned null");
            }
            output.write(pendingExport.getBytes(StandardCharsets.UTF_8));
            Toast.makeText(this, R.string.export_success, Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            Log.w(TAG, "Report export failed", e);
            Toast.makeText(this, getString(R.string.export_failed, e.getMessage()),
                    Toast.LENGTH_LONG).show();
        }
        pendingExport = null;
    }

    private void openUrl(String url) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (Exception e) {
            Log.w(TAG, "No browser for " + url, e);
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
        destroyed = true;
        loadGeneration++;
        mainHandler.removeCallbacksAndMessages(null);
        if (activeRunner != null) {
            activeRunner.cancel();
            activeRunner = null;
        }
        if (reportReader != null) {
            reportReader.stop();
        }
        reportExecutor.shutdownNow();
        gateExecutor.shutdownNow();
        executor.shutdownNow();
        super.onDestroy();
    }
}
