package com.example.riskdetect;

import java.util.ArrayList;
import java.util.List;

final class ReportItem {
    final String type;
    final String layer;
    final String status;
    final String location;
    final String path;
    final String operation;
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
        return type + "|" + layer + "|" + status + "|" + location + "|" + path + "|" + operation;
    }
}
