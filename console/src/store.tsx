import { createContext, useCallback, useContext, useMemo, useRef, useState, type ReactNode } from "react";
import { call, errorMessage } from "./api";

export interface ConsoleState {
  status: any | null;
  account: any | null;
  plugins: any[];
  contacts: any[];
  channels: any[];
  meters: Record<string, number>;
}

interface ConsoleContextValue {
  state: ConsoleState;
  token: string;
  loadStatus: () => Promise<any>;
  loadAccount: () => Promise<any>;
  loadContacts: (force?: boolean) => Promise<any[]>;
  loadChannels: (force?: boolean) => Promise<any[]>;
  refreshAll: () => Promise<void>;
  toast: (message: string, tone?: string) => void;
}

const ConsoleContext = createContext<ConsoleContextValue | null>(null);

export function useConsole(): ConsoleContextValue {
  const value = useContext(ConsoleContext);
  if (!value) throw new Error("useConsole 必须在 ConsoleProvider 内使用");
  return value;
}

interface ToastItem {
  id: number;
  message: string;
  tone: string;
}

export function ConsoleProvider({
  token,
  children,
  onUnauthorized,
}: {
  token: string;
  children: ReactNode;
  onUnauthorized?: (message: string) => void;
}) {
  const [state, setState] = useState<ConsoleState>({
    status: null,
    account: null,
    plugins: [],
    contacts: [],
    channels: [],
    meters: {},
  });
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const contactsAt = useRef(0);
  const channelsAt = useRef(0);
  const seq = useRef(1);
  const stateRef = useRef(state);
  stateRef.current = state;

  const toast = useCallback((message: string, tone = "") => {
    const id = seq.current++;
    setToasts((rows) => [...rows, { id, message, tone }]);
    window.setTimeout(() => setToasts((rows) => rows.filter((row) => row.id !== id)), 3200);
  }, []);

  const handleError = useCallback(
    (e: unknown) => {
      const err = e as { status?: number; message?: string };
      if (err && err.status === 401 && onUnauthorized) {
        onUnauthorized(errorMessage(e));
        return;
      }
      toast(errorMessage(e), "bad");
    },
    [onUnauthorized, toast],
  );

  const loadStatus = useCallback(async () => {
    const data = await call("status");
    setState((s) => ({ ...s, status: data, plugins: (data && data.plugins) || [] }));
    return data;
  }, []);

  const loadAccount = useCallback(async () => {
    const data = await call("account");
    setState((s) => ({
      ...s,
      account: data.account,
      meters: (data.summary && data.summary.meters) || {},
    }));
    return data;
  }, []);

  const loadContacts = useCallback(async (force = false) => {
    if (!force && contactsAt.current && Date.now() - contactsAt.current < 60_000) {
      return (await Promise.resolve(stateRef.current.contacts)) as any[];
    }
    const data = await call("contacts");
    contactsAt.current = Date.now();
    setState((s) => ({ ...s, contacts: data.contacts || [] }));
    return data.contacts || [];
  }, []);

  const loadChannels = useCallback(async (force = false) => {
    if (!force && channelsAt.current && Date.now() - channelsAt.current < 60_000) {
      return (await Promise.resolve(stateRef.current.channels)) as any[];
    }
    const data = await call("channels");
    channelsAt.current = Date.now();
    setState((s) => ({ ...s, channels: data.channels || [] }));
    return data.channels || [];
  }, []);

  const refreshAll = useCallback(async () => {
    await loadStatus();
    await loadAccount();
    contactsAt.current = 0;
    channelsAt.current = 0;
  }, [loadStatus, loadAccount]);

  const value = useMemo<ConsoleContextValue>(
    () => ({
      state,
      token,
      loadStatus: () => loadStatus().catch((e) => { handleError(e); throw e; }),
      loadAccount: () => loadAccount().catch((e) => { handleError(e); throw e; }),
      loadContacts: (force?: boolean) => loadContacts(force).catch((e) => { handleError(e); throw e; }),
      loadChannels: (force?: boolean) => loadChannels(force).catch((e) => { handleError(e); throw e; }),
      refreshAll: () => refreshAll().catch(handleError),
      toast,
    }),
    [state, token, loadStatus, loadAccount, loadContacts, loadChannels, refreshAll, handleError, toast],
  );

  return (
    <ConsoleContext.Provider value={value}>
      {children}
      <div className="toast-host" aria-live="polite">
        {toasts.map((item) => (
          <div key={item.id} className={"toast " + (item.tone || "")}>
            {item.message}
          </div>
        ))}
      </div>
    </ConsoleContext.Provider>
  );
}
