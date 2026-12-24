import axios from "axios";

const apiClient = axios.create({
  baseURL: "/api/v1",
  timeout: 30000,
  headers: { "Content-Type": "application/json" },
});

// Attach admin token to every request if available
apiClient.interceptors.request.use((config) => {
  const token = localStorage.getItem("admin_token");
  if (token) {
    config.headers["X-Admin-Token"] = token;
  }
  return config;
});

// Attach active domain_id to every request
apiClient.interceptors.request.use((config) => {
  const domainId = localStorage.getItem("active_domain_id");
  if (domainId) {
    config.params = { ...config.params, domain_id: domainId };
  }
  return config;
});

export default apiClient;
