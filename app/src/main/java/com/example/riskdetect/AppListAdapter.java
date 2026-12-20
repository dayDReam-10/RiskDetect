package com.example.riskdetect;

import android.content.Context;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.ImageView;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.List;

// ListView adapter that binds preloaded AppEntry icons/labels to item_app.xml.
// Icon loading happens in MainActivity, so getView does no PackageManager work.
final class AppListAdapter extends BaseAdapter {
    private final LayoutInflater inflater;
    private final String uidFormat;
    private final List<AppEntry> items = new ArrayList<>();

    AppListAdapter(Context context) {
        inflater = LayoutInflater.from(context);
        uidFormat = context.getString(R.string.uid_format);
    }

    void setItems(List<AppEntry> entries) {
        items.clear();
        items.addAll(entries);
        notifyDataSetChanged();
    }

    @Override
    public int getCount() {
        return items.size();
    }

    @Override
    public AppEntry getItem(int position) {
        return items.get(position);
    }

    @Override
    public long getItemId(int position) {
        return position;
    }

    @Override
    public View getView(int position, View convertView, ViewGroup parent) {
        ViewHolder holder;
        // Reuse the row and its child views while scrolling.
        if (convertView == null) {
            convertView = inflater.inflate(R.layout.item_app, parent, false);
            holder = new ViewHolder(convertView);
            convertView.setTag(holder);
        } else {
            holder = (ViewHolder) convertView.getTag();
        }

        AppEntry entry = getItem(position);
        holder.icon.setImageDrawable(entry.icon);
        holder.label.setText(entry.label);
        holder.packageName.setText(entry.packageName);
        holder.uid.setText(String.format(java.util.Locale.ROOT, uidFormat, entry.uid));
        return convertView;
    }

    // Cached child references avoid findViewById on every scroll frame.
    private static final class ViewHolder {
        final ImageView icon;
        final TextView label;
        final TextView packageName;
        final TextView uid;

        ViewHolder(View row) {
            icon = row.findViewById(R.id.app_icon);
            label = row.findViewById(R.id.app_name);
            packageName = row.findViewById(R.id.app_package);
            uid = row.findViewById(R.id.app_uid);
        }
    }
}
