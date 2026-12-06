import { useCallback, useEffect, useRef, useState } from "react";
import { fetchBoard, type BoardResponse } from "./api";

export function useBoard(drift = false) {
  const [board, setBoard] = useState<BoardResponse>();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const request = useRef<AbortController>(null);

  const loadBoard = useCallback(async (git = false) => {
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    setLoading(true);
    setError("");
    try {
      const data = await fetchBoard({ drift, git, signal: controller.signal });
      if (!controller.signal.aborted) setBoard(data);
    } catch (cause) {
      if (controller.signal.aborted) return;
      setBoard(undefined);
      setError(cause instanceof Error ? cause.message : "Could not load the task board.");
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }, [drift]);

  useEffect(() => {
    void loadBoard();
    return () => request.current?.abort();
  }, [loadBoard]);

  return { board, loading, error, loadBoard };
}
