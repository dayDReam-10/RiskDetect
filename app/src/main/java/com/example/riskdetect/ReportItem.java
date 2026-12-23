package com.example.riskdetect;

import java.util.ArrayList;
import java.util.List;

final class ReportItem {
    String type;
    String layer;
    String status;
    final String location;
    String path;
    String operation;
    final long pid;
    final long tid;
    final long timestamp;
    long times;
    final List<String> stack = new ArrayList<>();

    ReportItem(String type, String layer, String status, String location,
               String path, String operation,
               long times, long pid, long tid) {
        this.type = type;
        this.layer = layer;
        this.status = status;
        this.location = location;
        this.path = path;
        this.operation = operation;
        this.times = times;
        this.pid = pid;
        this.tid = tid;
        this.timestamp = System.currentTimeMillis();
    }

    String key() {
        return location;
    }

    void mergeFrom(ReportItem item) {
        type = item.type;
        layer = item.layer;
        status = item.status;
        path = item.path;
        operation = item.operation;
        times = item.times;
        if (!item.stack.isEmpty()) {
            stack.clear();
            stack.addAll(item.stack);
        }
    }
}
