package com.example.riskdetect;

import android.content.Context;
import android.graphics.Color;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.TextView;

import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

final class ReportAdapter extends BaseAdapter {
    private final LayoutInflater inflater;
    private final Set<String> expanded = new HashSet<>();
    private List<ReportItem> items;

    ReportAdapter(Context context, List<ReportItem> items) {
        this.inflater = LayoutInflater.from(context);
        this.items = items;
    }

    void setItems(List<ReportItem> items) {
        this.items = items;
        notifyDataSetChanged();
    }

    void toggle(int position) {
        ReportItem item = getItem(position);
        if (!expanded.remove(item.key())) {
            expanded.add(item.key());
        }
        notifyDataSetChanged();
    }

    @Override
    public int getCount() {
        return items.size();
    }

    @Override
    public ReportItem getItem(int position) {
        return items.get(position);
    }

    @Override
    public long getItemId(int position) {
        return position;
    }

    @Override
    public View getView(int position, View convertView, ViewGroup parent) {
        ViewHolder holder;
        if (convertView == null) {
            convertView = inflater.inflate(R.layout.item_report, parent, false);
            holder = new ViewHolder();
            holder.header = convertView.findViewById(R.id.report_header);
            holder.location = convertView.findViewById(R.id.report_location);
            holder.check = convertView.findViewById(R.id.report_check);
            holder.stack = convertView.findViewById(R.id.report_stack);
            convertView.setTag(holder);
        } else {
            holder = (ViewHolder) convertView.getTag();
        }

        ReportItem item = getItem(position);
        holder.header.setText(String.format(Locale.ROOT, "%s  ·  %s  ·  %s  ×%d",
                item.type, item.layer.toUpperCase(Locale.ROOT), item.status, item.times));
        int color = R.color.status_observed;
        int icon = R.drawable.ic_observed;
        if ("Detected".equals(item.status)) {
            color = R.color.status_detected;
            icon = R.drawable.ic_detected;
        } else if ("Passed".equals(item.status)) {
            color = R.color.status_passed;
            icon = R.drawable.ic_passed;
        }
        holder.header.setTextColor(convertView.getContext().getColor(color));
        holder.header.setCompoundDrawablesWithIntrinsicBounds(icon, 0, 0, 0);
        holder.header.setCompoundDrawablePadding(8);
        holder.location.setText("{location: " + item.location + "}");
        holder.check.setText("check: " + item.operation + "  " + item.path);
        if (expanded.contains(item.key())) {
            StringBuilder builder = new StringBuilder("backtrace:\n");
            if (item.stack.isEmpty()) {
                builder.append("  unavailable");
            } else {
                for (int i = 0; i < item.stack.size(); ++i) {
                    builder.append("  #").append(i).append(' ').append(item.stack.get(i)).append('\n');
                }
            }
            holder.stack.setText(builder.toString().trim());
            holder.stack.setVisibility(View.VISIBLE);
        } else {
            holder.stack.setVisibility(View.GONE);
        }
        return convertView;
    }

    private static final class ViewHolder {
        TextView header;
        TextView location;
        TextView check;
        TextView stack;
    }
}
