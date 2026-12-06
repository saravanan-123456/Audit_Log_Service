import axios, { AxiosError } from "axios";

const TOKEN_STORAGE_KEY = "audit_log_jwt";

export function getStoredToken(): string | null {
  return sessionStorage.getItem(TOKEN_STORAGE_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

export const apiClient = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL || "/api/v1",
  timeout: 15000,
  headers: {
    "Content-Type": "application/json",
  },
});

apiClient.interceptors.request.use((config) => {
  const token = getStoredToken();
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

export function extractApiErrorMessage(err: unknown): string {
  if (axios.isAxiosError(err)) {
    const axiosErr = err as AxiosError<{ error?: { message?: string }; detail?: string }>;
    if (axiosErr.response?.data?.error?.message) {
      return axiosErr.response.data.error.message;
    }
    if (typeof axiosErr.response?.data?.detail === "string") {
      return axiosErr.response.data.detail;
    }
    if (axiosErr.response?.status === 403) {
      return "Access denied: your current role does not have permission for this action.";
    }
    if (axiosErr.response?.status === 401) {
      return "Authentication required or session expired. Please sign in again.";
    }
    return axiosErr.message || "Request failed";
  }
  if (err instanceof Error) {
    return err.message;
  }
  return "An unexpected error occurred";
}
