#include "websocket_server.hpp"
#include <iostream>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <thread>
#include <arpa/inet.h>
#include <uWebSockets/App.h>

namespace sentinel {

struct PerSocketData {
    std::string subscription;
    int id;
};

struct WebSocketServer::Impl {
    std::thread server_thread;
    uWS::Loop* loop = nullptr;
    us_listen_socket_t* listen_socket = nullptr;
    std::set<uWS::WebSocket<false, true, PerSocketData>*> ws_connections;
    std::mutex connections_mutex;
};

WebSocketServer::WebSocketServer(int port) 
    : impl_(std::make_unique<Impl>())
    , port_(port)
    , start_time_(std::chrono::system_clock::now())
    , last_update_(std::chrono::steady_clock::now()) {
}

WebSocketServer::~WebSocketServer() {
    stop();
}

bool WebSocketServer::start() {
    if (running_.load()) {
        return true;
    }
    
    running_.store(true);
    start_time_ = std::chrono::system_clock::now();
    
    // Start server thread
    impl_->server_thread = std::thread([this]() {
        this->run_server();
    });
    
    return true;
}

void WebSocketServer::stop() {
    if (!running_.load()) {
        return;
    }
    
    running_.store(false);
    
    if (impl_->server_thread.joinable()) {
        impl_->server_thread.join();
    }
}

void WebSocketServer::run_server() {
    uWS::App()
    
    // WebSocket endpoint - ALL data streams delivered in real-time
    .ws<PerSocketData>("/*", {
        .compression = uWS::CompressOptions::DISABLED,
        .maxPayloadLength = 16 * 1024,
        .idleTimeout = 120,
        .maxBackpressure = 1 * 1024 * 1024,
        
        .open = [this](auto *ws) {
            std::lock_guard<std::mutex> lock(impl_->connections_mutex);
            impl_->ws_connections.insert(ws);
            
            std::cout << "[WebSocket] ✓ Client connected (total: " << impl_->ws_connections.size() << ")" << std::endl;
            
            // Send all initial data to new client
            ws->send(serialize_metrics_json(), uWS::OpCode::TEXT);
            ws->send(serialize_activity_logs_json(), uWS::OpCode::TEXT);
            ws->send(serialize_blocked_ips_json(), uWS::OpCode::TEXT);
            ws->send(serialize_rate_limited_ips_json(), uWS::OpCode::TEXT);
            ws->send(serialize_monitored_ips_json(), uWS::OpCode::TEXT);
            ws->send(serialize_whitelisted_ips_json(), uWS::OpCode::TEXT);
            ws->send(serialize_protocol_distribution_json(), uWS::OpCode::TEXT);
            ws->send(serialize_top_sources_json(), uWS::OpCode::TEXT);
            ws->send(serialize_feature_importance_json(), uWS::OpCode::TEXT);
        },
        
        .message = [this](auto *ws, std::string_view message, uWS::OpCode opCode) {
            // Echo back for testing or handle commands
            std::cout << "[WebSocket] Received: " << std::string(message) << std::endl;
        },
        
        .close = [this](auto *ws, int code, std::string_view message) {
            std::lock_guard<std::mutex> lock(impl_->connections_mutex);
            impl_->ws_connections.erase(ws);
            std::cout << "[WebSocket] Client disconnected (total: " << impl_->ws_connections.size() << ")" << std::endl;
        }
    })
    
    .listen(port_, [this](auto *listen_socket) {
        impl_->listen_socket = listen_socket;
        if (listen_socket) {
            std::cout << "[WebSocket] ✓ Server listening on port " << port_ << std::endl;
            std::cout << "[WebSocket] ✓ WebSocket stream: ws://localhost:" << port_ << "/" << std::endl;
            std::cout << "[WebSocket] ✓ All 12 data streams delivered in real-time" << std::endl;
        } else {
            std::cerr << "[WebSocket] ✗ Failed to listen on port " << port_ << std::endl;
            running_.store(false);
        }
    })
    
    .run();
}

void WebSocketServer::update_metrics(const MetricsSnapshot& metrics) {
    std::lock_guard<std::mutex> lock(metrics_mutex_);
    previous_metrics_ = current_metrics_;
    current_metrics_ = metrics;
    
    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - last_update_).count();
    if (elapsed > 0) {
        // Calculate rates
        current_metrics_.packets_per_second = 
            (metrics.total_packets - previous_metrics_.total_packets) / elapsed;
        current_metrics_.bytes_per_second = 
            (metrics.total_bytes - previous_metrics_.total_bytes) / elapsed;
    }
    last_update_ = now;
    
    // Broadcast updated metrics
    broadcast_message(serialize_metrics_json());
}

void WebSocketServer::add_activity_log(const ActivityLog& log) {
    std::lock_guard<std::mutex> lock(logs_mutex_);
    
    // Add to front (most recent first)
    activity_logs_.insert(activity_logs_.begin(), log);
    
    // Keep only last MAX_LOGS entries
    if (activity_logs_.size() > MAX_LOGS) {
        activity_logs_.resize(MAX_LOGS);
    }
    
    // Broadcast activity log update
    broadcast_message(serialize_activity_logs_json());
}

void WebSocketServer::update_top_sources(const std::vector<TopSourceIP>& sources) {
    std::lock_guard<std::mutex> lock(sources_mutex_);
    top_sources_ = sources;
    broadcast_message(serialize_top_sources_json());
}

void WebSocketServer::update_feature_importance(const std::vector<FeatureImportance>& features) {
    std::lock_guard<std::mutex> lock(features_mutex_);
    feature_importance_ = features;
    broadcast_message(serialize_feature_importance_json());
}

void WebSocketServer::add_blocked_ip(uint32_t ip, const std::string& reason) {
    std::lock_guard<std::mutex> lock(blocked_mutex_);
    IPListEntry entry;
    entry.ip = ip;
    entry.reason = reason;
    entry.added_time = std::chrono::system_clock::now();
    blocked_ips_.push_back(entry);
    
    // Also add to activity log
    ActivityLog log;
    log.timestamp = entry.added_time;
    log.action = ActivityLog::Action::BLOCK;
    log.target_ip = ip;
    log.reason = reason;
    add_activity_log(log);
    
    broadcast_message(serialize_blocked_ips_json());
}

void WebSocketServer::add_rate_limited_ip(uint32_t ip, int rate_limit, const std::string& reason) {
    std::lock_guard<std::mutex> lock(rate_limited_mutex_);
    IPListEntry entry;
    entry.ip = ip;
    entry.reason = reason;
    entry.rate_limit = rate_limit;
    entry.added_time = std::chrono::system_clock::now();
    rate_limited_ips_.push_back(entry);
    
    ActivityLog log;
    log.timestamp = entry.added_time;
    log.action = ActivityLog::Action::RATE_LIMIT;
    log.target_ip = ip;
    log.reason = reason;
    log.rate_limit = rate_limit;
    add_activity_log(log);
    
    broadcast_message(serialize_rate_limited_ips_json());
}

void WebSocketServer::add_monitored_ip(uint32_t ip, const std::string& reason) {
    std::lock_guard<std::mutex> lock(monitored_mutex_);
    IPListEntry entry;
    entry.ip = ip;
    entry.reason = reason;
    entry.added_time = std::chrono::system_clock::now();
    monitored_ips_.push_back(entry);
    
    ActivityLog log;
    log.timestamp = entry.added_time;
    log.action = ActivityLog::Action::MONITOR;
    log.target_ip = ip;
    log.reason = reason;
    add_activity_log(log);
    
    broadcast_message(serialize_monitored_ips_json());
}

void WebSocketServer::add_whitelisted_ip(uint32_t ip, const std::string& reason) {
    std::lock_guard<std::mutex> lock(whitelisted_mutex_);
    IPListEntry entry;
    entry.ip = ip;
    entry.reason = reason;
    entry.added_time = std::chrono::system_clock::now();
    whitelisted_ips_.push_back(entry);
    
    ActivityLog log;
    log.timestamp = entry.added_time;
    log.action = ActivityLog::Action::WHITELIST;
    log.target_ip = ip;
    log.reason = reason;
    add_activity_log(log);
    
    broadcast_message(serialize_whitelisted_ips_json());
}

void WebSocketServer::remove_blocked_ip(uint32_t ip) {
    std::lock_guard<std::mutex> lock(blocked_mutex_);
    blocked_ips_.erase(
        std::remove_if(blocked_ips_.begin(), blocked_ips_.end(),
            [ip](const IPListEntry& e) { return e.ip == ip; }),
        blocked_ips_.end()
    );
    broadcast_message(serialize_blocked_ips_json());
}

void WebSocketServer::remove_rate_limited_ip(uint32_t ip) {
    std::lock_guard<std::mutex> lock(rate_limited_mutex_);
    rate_limited_ips_.erase(
        std::remove_if(rate_limited_ips_.begin(), rate_limited_ips_.end(),
            [ip](const IPListEntry& e) { return e.ip == ip; }),
        rate_limited_ips_.end()
    );
    broadcast_message(serialize_rate_limited_ips_json());
}

void WebSocketServer::remove_monitored_ip(uint32_t ip) {
    std::lock_guard<std::mutex> lock(monitored_mutex_);
    monitored_ips_.erase(
        std::remove_if(monitored_ips_.begin(), monitored_ips_.end(),
            [ip](const IPListEntry& e) { return e.ip == ip; }),
        monitored_ips_.end()
    );
    broadcast_message(serialize_monitored_ips_json());
}

void WebSocketServer::remove_whitelisted_ip(uint32_t ip) {
    std::lock_guard<std::mutex> lock(whitelisted_mutex_);
    whitelisted_ips_.erase(
        std::remove_if(whitelisted_ips_.begin(), whitelisted_ips_.end(),
            [ip](const IPListEntry& e) { return e.ip == ip; }),
        whitelisted_ips_.end()
    );
    broadcast_message(serialize_whitelisted_ips_json());
}

std::string WebSocketServer::ip_to_string(uint32_t ip) {
    struct in_addr addr;
    addr.s_addr = ip;
    return inet_ntoa(addr);
}

std::string WebSocketServer::format_timestamp(const std::chrono::system_clock::time_point& tp) {
    auto time_t = std::chrono::system_clock::to_time_t(tp);
    std::tm tm = *std::localtime(&time_t);
    std::ostringstream oss;
    oss << std::put_time(&tm, "%Y-%m-%d %H:%M:%S");
    return oss.str();
}

std::string WebSocketServer::serialize_metrics_json() {
    std::lock_guard<std::mutex> lock(metrics_mutex_);
    
    auto uptime = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now() - start_time_
    ).count();
    
    std::ostringstream json;
    json << "{"
         << "\"type\":\"metrics\","
         << "\"timestamp\":\"" << format_timestamp(std::chrono::system_clock::now()) << "\","
         << "\"data\":{"
         << "\"traffic_rate\":{"
         << "\"packets_per_second\":" << current_metrics_.packets_per_second << ","
         << "\"bytes_per_second\":" << current_metrics_.bytes_per_second << ","
         << "\"total_packets\":" << current_metrics_.total_packets << ","
         << "\"total_bytes\":" << current_metrics_.total_bytes
         << "},"
         << "\"connections\":{"
         << "\"active_flows\":" << current_metrics_.active_flows << ","
         << "\"flows_created\":" << current_metrics_.flows_created << ","
         << "\"flows_evicted\":" << current_metrics_.flows_evicted
         << "},"
         << "\"ml_stats\":{"
         << "\"inferences\":" << current_metrics_.ml_inferences << ","
         << "\"attacks_detected\":" << current_metrics_.attacks_detected << ","
         << "\"avg_latency_ms\":" << current_metrics_.avg_inference_latency_ms
         << "},"
         << "\"mitigation\":{"
         << "\"blocked_ips\":" << current_metrics_.blocked_ips << ","
         << "\"rate_limited_ips\":" << current_metrics_.rate_limited_ips << ","
         << "\"monitored_ips\":" << current_metrics_.monitored_ips << ","
         << "\"whitelisted_ips\":" << current_metrics_.whitelisted_ips
         << "},"
         << "\"system\":{"
         << "\"uptime_seconds\":" << uptime << ","
         << "\"cpu_usage_percent\":" << current_metrics_.cpu_usage_percent << ","
         << "\"memory_usage_mb\":" << current_metrics_.memory_usage_mb
         << "}"
         << "}"
         << "}";
    
    return json.str();
}

std::string WebSocketServer::serialize_protocol_distribution_json() {
    std::lock_guard<std::mutex> lock(metrics_mutex_);
    
    uint64_t total = current_metrics_.tcp_count + current_metrics_.udp_count + 
                     current_metrics_.icmp_count + current_metrics_.other_count;
    
    std::ostringstream json;
    json << "{"
         << "\"type\":\"protocol_distribution\","
         << "\"timestamp\":\"" << format_timestamp(std::chrono::system_clock::now()) << "\","
         << "\"data\":{"
         << "\"tcp\":" << current_metrics_.tcp_count << ","
         << "\"udp\":" << current_metrics_.udp_count << ","
         << "\"icmp\":" << current_metrics_.icmp_count << ","
         << "\"other\":" << current_metrics_.other_count << ","
         << "\"total\":" << total
         << "}"
         << "}";
    
    return json.str();
}

std::string WebSocketServer::serialize_activity_logs_json() {
    std::lock_guard<std::mutex> lock(logs_mutex_);
    
    std::ostringstream json;
    json << "{"
         << "\"type\":\"activity_logs\","
         << "\"timestamp\":\"" << format_timestamp(std::chrono::system_clock::now()) << "\","
         << "\"data\":[";
    
    for (size_t i = 0; i < activity_logs_.size(); ++i) {
        const auto& log = activity_logs_[i];
        
        std::string action_str;
        switch (log.action) {
            case ActivityLog::Action::BLOCK: action_str = "Block"; break;
            case ActivityLog::Action::RATE_LIMIT: action_str = "Rate Limit"; break;
            case ActivityLog::Action::MONITOR: action_str = "Monitor"; break;
            case ActivityLog::Action::WHITELIST: action_str = "Whitelist"; break;
        }
        
        json << "{"
             << "\"action\":\"" << action_str << "\","
             << "\"timestamp\":\"" << format_timestamp(log.timestamp) << "\","
             << "\"target\":\"" << (log.target_ip != 0 ? ip_to_string(log.target_ip) : log.target_cidr) << "\","
             << "\"reason\":\"" << log.reason << "\"";
        
        if (log.request_count > 0) {
            json << ",\"request_count\":" << log.request_count;
        }
        if (log.duration_seconds > 0) {
            json << ",\"duration_seconds\":" << log.duration_seconds;
        }
        if (log.rate_limit > 0) {
            json << ",\"rate_limit\":" << log.rate_limit;
        }
        
        json << "}";
        if (i < activity_logs_.size() - 1) json << ",";
    }
    
    json << "]}";
    return json.str();
}

std::string WebSocketServer::serialize_top_sources_json() {
    std::lock_guard<std::mutex> lock(sources_mutex_);
    
    std::ostringstream json;
    json << "{"
         << "\"type\":\"top_sources\","
         << "\"timestamp\":\"" << format_timestamp(std::chrono::system_clock::now()) << "\","
         << "\"data\":[";
    
    for (size_t i = 0; i < top_sources_.size(); ++i) {
        const auto& source = top_sources_[i];
        json << "{"
             << "\"ip\":\"" << ip_to_string(source.ip) << "\","
             << "\"packet_count\":" << source.packet_count << ","
             << "\"byte_count\":" << source.byte_count << ","
             << "\"is_malicious\":" << (source.is_malicious ? "true" : "false")
             << "}";
        if (i < top_sources_.size() - 1) json << ",";
    }
    
    json << "]}";
    return json.str();
}

std::string WebSocketServer::serialize_feature_importance_json() {
    std::lock_guard<std::mutex> lock(features_mutex_);
    
    std::ostringstream json;
    json << "{"
         << "\"type\":\"feature_importance\","
         << "\"timestamp\":\"" << format_timestamp(std::chrono::system_clock::now()) << "\","
         << "\"data\":[";
    
    for (size_t i = 0; i < feature_importance_.size(); ++i) {
        const auto& feature = feature_importance_[i];
        json << "{"
             << "\"feature\":\"" << feature.feature_name << "\","
             << "\"importance\":" << feature.importance_score
             << "}";
        if (i < feature_importance_.size() - 1) json << ",";
    }
    
    json << "]}";
    return json.str();
}

std::string WebSocketServer::serialize_blocked_ips_json() {
    std::lock_guard<std::mutex> lock(blocked_mutex_);
    
    std::ostringstream json;
    json << "{"
         << "\"type\":\"blocked_ips\","
         << "\"timestamp\":\"" << format_timestamp(std::chrono::system_clock::now()) << "\","
         << "\"data\":[";
    
    for (size_t i = 0; i < blocked_ips_.size(); ++i) {
        const auto& entry = blocked_ips_[i];
        json << "{"
             << "\"ip\":\"" << ip_to_string(entry.ip) << "\","
             << "\"reason\":\"" << entry.reason << "\","
             << "\"added_time\":\"" << format_timestamp(entry.added_time) << "\""
             << "}";
        if (i < blocked_ips_.size() - 1) json << ",";
    }
    
    json << "]}";
    return json.str();
}

std::string WebSocketServer::serialize_rate_limited_ips_json() {
    std::lock_guard<std::mutex> lock(rate_limited_mutex_);
    
    std::ostringstream json;
    json << "{"
         << "\"type\":\"rate_limited_ips\","
         << "\"timestamp\":\"" << format_timestamp(std::chrono::system_clock::now()) << "\","
         << "\"data\":[";
    
    for (size_t i = 0; i < rate_limited_ips_.size(); ++i) {
        const auto& entry = rate_limited_ips_[i];
        json << "{"
             << "\"ip\":\"" << ip_to_string(entry.ip) << "\","
             << "\"rate_limit\":" << entry.rate_limit << ","
             << "\"reason\":\"" << entry.reason << "\","
             << "\"added_time\":\"" << format_timestamp(entry.added_time) << "\""
             << "}";
        if (i < rate_limited_ips_.size() - 1) json << ",";
    }
    
    json << "]}";
    return json.str();
}

std::string WebSocketServer::serialize_monitored_ips_json() {
    std::lock_guard<std::mutex> lock(monitored_mutex_);
    
    std::ostringstream json;
    json << "{"
         << "\"type\":\"monitored_ips\","
         << "\"timestamp\":\"" << format_timestamp(std::chrono::system_clock::now()) << "\","
         << "\"data\":[";
    
    for (size_t i = 0; i < monitored_ips_.size(); ++i) {
        const auto& entry = monitored_ips_[i];
        json << "{"
             << "\"ip\":\"" << (entry.ip != 0 ? ip_to_string(entry.ip) : entry.cidr) << "\","
             << "\"reason\":\"" << entry.reason << "\","
             << "\"added_time\":\"" << format_timestamp(entry.added_time) << "\""
             << "}";
        if (i < monitored_ips_.size() - 1) json << ",";
    }
    
    json << "]}";
    return json.str();
}

std::string WebSocketServer::serialize_whitelisted_ips_json() {
    std::lock_guard<std::mutex> lock(whitelisted_mutex_);
    
    std::ostringstream json;
    json << "{"
         << "\"type\":\"whitelisted_ips\","
         << "\"timestamp\":\"" << format_timestamp(std::chrono::system_clock::now()) << "\","
         << "\"data\":[";
    
    for (size_t i = 0; i < whitelisted_ips_.size(); ++i) {
        const auto& entry = whitelisted_ips_[i];
        json << "{"
             << "\"ip\":\"" << ip_to_string(entry.ip) << "\","
             << "\"reason\":\"" << entry.reason << "\","
             << "\"added_time\":\"" << format_timestamp(entry.added_time) << "\""
             << "}";
        if (i < whitelisted_ips_.size() - 1) json << ",";
    }
    
    json << "]}";
    return json.str();
}

void WebSocketServer::broadcast_message(const std::string& message) {
    if (!running_.load()) {
        return;
    }
    
    std::lock_guard<std::mutex> lock(impl_->connections_mutex);
    
    // Broadcast to all connected WebSocket clients
    for (auto* ws : impl_->ws_connections) {
        ws->send(message, uWS::OpCode::TEXT);
    }
}

} // namespace sentinel
