import { useState } from "react";
import { KeyRound, Shield } from "lucide-react";
import { getErrorMessage, setStoredToken, uebaApi } from "../api/client";
import type { AuthSession } from "../types/ueba";
import { Button, ErrorBanner } from "./ui/Primitives";

interface AuthGateProps {
  onAuthenticated: (session: AuthSession) => void;
  sessionNotice?: string | null;
  onDismissNotice?: () => void;
}

export function AuthGate({
  onAuthenticated,
  sessionNotice,
  onDismissNotice,
}: AuthGateProps) {
  const [token, setToken] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    onDismissNotice?.();
    setLoading(true);
    try {
      setStoredToken(token);
      const session = await uebaApi.authMe();
      setToken("");
      onAuthenticated(session);
    } catch (err) {
      setStoredToken("");
      setError(getErrorMessage(err, "Authentication failed."));
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#0D1117] flex items-center justify-center p-6">
      <div className="w-full max-w-md rounded-md bg-[#151B23] border border-[#28313D] overflow-hidden">
        <div className="px-6 py-5 border-b border-[#28313D] bg-[#10151C] flex items-center gap-3">
          <div className="p-2 rounded bg-[#1A222C] border border-[#28313D] text-[#5B9E9A]">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-sm font-semibold text-[#E2E8F0] tracking-tight">
              UEBA Console
            </h1>
            <p className="text-[11px] text-[#929EAD]">
              Security Behavioral Analytics — Authenticated Access
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} autoComplete="off" className="p-6 space-y-4">
          {sessionNotice && (
            <ErrorBanner message={sessionNotice} onDismiss={onDismissNotice} />
          )}

          <div>
            <label
              htmlFor="ueba-api-token"
              className="block text-xs font-medium text-[#E2E8F0] mb-1.5"
            >
              API Session Token
            </label>
            <div className="relative">
              <KeyRound className="w-4 h-4 text-[#687586] absolute left-3 top-2.5" />
              <input
                id="ueba-api-token"
                name="ueba_api_token"
                type="password"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                required
                autoFocus
                autoComplete="off"
                spellCheck={false}
                autoCapitalize="none"
                placeholder="Enter viewer, analyst, or admin bearer token"
                className="w-full pl-9 pr-3 py-2 bg-[#0D1117] border border-[#28313D] rounded text-xs text-[#E2E8F0] placeholder-[#687586] focus:outline-none focus:border-[#5B9E9A]"
              />
            </div>
            <p className="mt-1.5 text-[11px] text-[#687586]">
              Token is stored in browser <code className="text-[#929EAD]">sessionStorage</code> only.
            </p>
          </div>

          {error && <ErrorBanner message={error} />}

          <Button
            type="submit"
            variant="primary"
            size="md"
            disabled={loading || !token.trim()}
            className="w-full"
          >
            {loading ? "Verifying session..." : "Sign In"}
          </Button>
        </form>
      </div>
    </div>
  );
}
