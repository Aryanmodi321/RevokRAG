import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError } from "../services/api";

export interface ApiState<T> {
  data: T | undefined;
  error: ApiError | undefined;
  loading: boolean;
  reload: () => void;
}

/** Load data from the API. `deps` re-trigger the load; `pollMs` refreshes it. */
export function useApi<T>(loader: () => Promise<T>, deps: unknown[] = [], pollMs?: number): ApiState<T> {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<ApiError>();
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  const loaderRef = useRef(loader);
  loaderRef.current = loader;

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    loaderRef
      .current()
      .then((value) => {
        if (cancelled) return;
        setData(value);
        setError(undefined);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        setError(err instanceof ApiError ? err : new ApiError("network", 0, "Unexpected error"));
      })
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);

  useEffect(() => {
    if (!pollMs) return;
    const handle = window.setInterval(() => setTick((t) => t + 1), pollMs);
    return () => window.clearInterval(handle);
  }, [pollMs]);

  useEffect(() => {
    const onToken = () => setTick((t) => t + 1);
    window.addEventListener("revokrag-token", onToken);
    return () => window.removeEventListener("revokrag-token", onToken);
  }, []);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { data, error, loading, reload };
}
