#pragma once

#include <sdn_control/types.hpp>
#include <string>
#include <curl/curl.h>

namespace sdn_control {

// OpenDaylight REST API client
class ODLClient {
public:
    explicit ODLClient(const Config& config);
    ~ODLClient();
    
    // Initialize connection
    bool initialize();
    
    // Install flow rule
    bool install_flow(const std::string& flow_id, const std::string& json_payload);
    
    // Delete flow rule
    bool delete_flow(const std::string& flow_id);
    
    // Get flow rule status
    bool get_flow_status(const std::string& flow_id, std::string& response);
    
    // Test connection
    bool test_connection();
    
    // Get last error
    const std::string& last_error() const { return last_error_; }
    
    // Get statistics
    uint64_t requests_sent() const { return requests_sent_; }
    uint64_t requests_failed() const { return requests_failed_; }
    
private:
    Config config_;
    CURL* curl_;
    std::string base_url_;
    std::string last_error_;
    uint64_t requests_sent_;
    uint64_t requests_failed_;
    
    bool send_request(const std::string& url, const std::string& method,
                      const std::string& payload, std::string& response);
    
    static size_t write_callback(void* contents, size_t size, size_t nmemb, void* userp);
};

} // namespace sdn_control
