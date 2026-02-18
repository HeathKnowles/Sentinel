#include <sdn_control/odl_client.hpp>
#include <iostream>
#include <sstream>
#include <cstring>

namespace sdn_control {

ODLClient::ODLClient(const Config& config)
    : config_(config)
    , curl_(nullptr)
    , requests_sent_(0)
    , requests_failed_(0) {
    
    std::ostringstream url;
    url << "http://" << config_.odl_host << ":" << config_.odl_port;
    base_url_ = url.str();
}

ODLClient::~ODLClient() {
    if (curl_) {
        curl_easy_cleanup(curl_);
    }
}

bool ODLClient::initialize() {
    curl_global_init(CURL_GLOBAL_DEFAULT);
    curl_ = curl_easy_init();
    
    if (!curl_) {
        last_error_ = "Failed to initialize libcurl";
        return false;
    }
    
    return test_connection();
}

size_t ODLClient::write_callback(void* contents, size_t size, size_t nmemb, void* userp) {
    size_t total_size = size * nmemb;
    std::string* response = static_cast<std::string*>(userp);
    response->append(static_cast<char*>(contents), total_size);
    return total_size;
}

bool ODLClient::send_request(const std::string& url, const std::string& method,
                              const std::string& payload, std::string& response) {
    if (!curl_) {
        last_error_ = "CURL not initialized";
        return false;
    }
    
    curl_easy_reset(curl_);
    
    // Set URL
    curl_easy_setopt(curl_, CURLOPT_URL, url.c_str());
    
    // Set method
    if (method == "PUT") {
        curl_easy_setopt(curl_, CURLOPT_CUSTOMREQUEST, "PUT");
    } else if (method == "DELETE") {
        curl_easy_setopt(curl_, CURLOPT_CUSTOMREQUEST, "DELETE");
    } else if (method == "POST") {
        curl_easy_setopt(curl_, CURLOPT_POST, 1L);
    }
    
    // Set authentication
    std::string auth = config_.odl_username + ":" + config_.odl_password;
    curl_easy_setopt(curl_, CURLOPT_USERPWD, auth.c_str());
    curl_easy_setopt(curl_, CURLOPT_HTTPAUTH, CURLAUTH_BASIC);
    
    // Set headers
    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    headers = curl_slist_append(headers, "Accept: application/json");
    curl_easy_setopt(curl_, CURLOPT_HTTPHEADER, headers);
    
    // Set payload if provided
    if (!payload.empty()) {
        curl_easy_setopt(curl_, CURLOPT_POSTFIELDS, payload.c_str());
    }
    
    // Set response callback
    response.clear();
    curl_easy_setopt(curl_, CURLOPT_WRITEFUNCTION, write_callback);
    curl_easy_setopt(curl_, CURLOPT_WRITEDATA, &response);
    
    // Set timeout
    curl_easy_setopt(curl_, CURLOPT_TIMEOUT, 5L);
    curl_easy_setopt(curl_, CURLOPT_CONNECTTIMEOUT, 2L);
    
    // Perform request
    CURLcode res = curl_easy_perform(curl_);
    
    curl_slist_free_all(headers);
    
    if (res != CURLE_OK) {
        last_error_ = std::string("CURL error: ") + curl_easy_strerror(res);
        return false;
    }
    
    // Check HTTP response code
    long http_code = 0;
    curl_easy_getinfo(curl_, CURLINFO_RESPONSE_CODE, &http_code);
    
    if (http_code < 200 || http_code >= 300) {
        std::ostringstream oss;
        oss << "HTTP error: " << http_code;
        last_error_ = oss.str();
        return false;
    }
    
    return true;
}

bool ODLClient::install_flow(const std::string& flow_id, const std::string& json_payload) {
    requests_sent_++;
    
    std::ostringstream url;
    url << base_url_ << "/restconf/config/opendaylight-inventory:nodes/node/"
        << config_.odl_topology << "/table/0/flow/" << flow_id;
    
    std::string response;
    bool success = send_request(url.str(), "PUT", json_payload, response);
    
    if (!success) {
        requests_failed_++;
        if (config_.log_level >= 1) {
            std::cerr << "Failed to install flow " << flow_id << ": " 
                     << last_error_ << std::endl;
        }
    } else {
        if (config_.log_level >= 2) {
            std::cout << "Installed flow " << flow_id << std::endl;
        }
    }
    
    return success;
}

bool ODLClient::delete_flow(const std::string& flow_id) {
    requests_sent_++;
    
    std::ostringstream url;
    url << base_url_ << "/restconf/config/opendaylight-inventory:nodes/node/"
        << config_.odl_topology << "/table/0/flow/" << flow_id;
    
    std::string response;
    bool success = send_request(url.str(), "DELETE", "", response);
    
    if (!success) {
        requests_failed_++;
        if (config_.log_level >= 1) {
            std::cerr << "Failed to delete flow " << flow_id << ": " 
                     << last_error_ << std::endl;
        }
    } else {
        if (config_.log_level >= 2) {
            std::cout << "Deleted flow " << flow_id << std::endl;
        }
    }
    
    return success;
}

bool ODLClient::get_flow_status(const std::string& flow_id, std::string& response) {
    std::ostringstream url;
    url << base_url_ << "/restconf/operational/opendaylight-inventory:nodes/node/"
        << config_.odl_topology << "/table/0/flow/" << flow_id;
    
    return send_request(url.str(), "GET", "", response);
}

bool ODLClient::test_connection() {
    std::ostringstream url;
    url << base_url_ << "/restconf/operational/opendaylight-inventory:nodes";
    
    std::string response;
    bool success = send_request(url.str(), "GET", "", response);
    
    if (success) {
        if (config_.log_level >= 1) {
            std::cout << "OpenDaylight connection successful: " 
                     << config_.odl_host << ":" << config_.odl_port << std::endl;
        }
    } else {
        std::cerr << "Failed to connect to OpenDaylight: " << last_error_ << std::endl;
    }
    
    return success;
}

} // namespace sdn_control
