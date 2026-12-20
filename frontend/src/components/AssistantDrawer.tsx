import { useEffect, useRef, useState } from "react";
import { Bot, Send, Shield, X } from "lucide-react";
import { api } from "../api/client";
import type { ChatMessage, Incident } from "../types";

interface AssistantDrawerProps {
  open: boolean;
  onClose: () => void;
  incident: Incident | null;
}

export function AssistantDrawer({ open, onClose, incident }: AssistantDrawerProps) {
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [input, setInput] = useState("");
  const [sending, setSending] = useState(false);
  const endRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    api
      .getChatMessages(incident?.id ?? null)
      .then(setMessages)
      .catch(() => setMessages([]));
  }, [open, incident?.id]);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, sending]);

  const handleSend = async (preset?: string) => {
    const text = (preset ?? input).trim();
    if (!text || sending) return;
    setInput("");
    setSending(true);
    const tempUser: ChatMessage = {
      id: Date.now(),
      incident_id: incident?.id ?? null,
      role: "user",
      content: text,
      created_at: new Date().toISOString(),
    };
    setMessages((prev) => [...prev, tempUser]);
    try {
      const res = await api.sendChat(text, incident?.id ?? null);
      setMessages((prev) => [
        ...prev,
        {
          id: Date.now() + 1,
          incident_id: incident?.id ?? null,
          role: "assistant",
          content: res.reply,
          created_at: res.created_at,
        },
      ]);
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        {
          id: Date.now() + 1,
          incident_id: incident?.id ?? null,
          role: "assistant",
          content: `暫時無法連線至後端 API：${err instanceof Error ? err.message : "未知錯誤"}`,
          created_at: new Date().toISOString(),
        },
      ]);
    } finally {
      setSending(false);
    }
  };

  if (!open) return null;

  const quickPrompts = incident
    ? ["為什麼判定有風險？", "有 Prompt Injection 嗎？", "建議怎麼處理？", "隔離後可以還原嗎？"]
    : ["如何辨識假 Offer 釣魚信？", "AEGIS 怎麼防止 Prompt Injection？"];

  return (
    <div className="fixed inset-y-0 right-0 z-50 flex w-full max-w-md flex-col border-l border-cyan-500/20 bg-[#080e1a]/95 shadow-2xl backdrop-blur-xl">
      <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-300">
            <Bot className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-sm font-semibold text-white">AI 安全助理</h2>
            <p className="text-[11px] text-slate-400">
              {incident ? `已鎖定事件：${incident.target_label.slice(0, 26)}` : "全域安全諮詢模式"}
            </p>
          </div>
        </div>
        <button
          onClick={onClose}
          className="rounded-lg p-1.5 text-slate-400 transition hover:bg-slate-800 hover:text-white"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <div className="flex-1 space-y-3 overflow-y-auto px-4 py-4">
        {messages.length === 0 && (
          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 text-xs leading-relaxed text-slate-300">
            <div className="mb-2 flex items-center gap-1.5 font-semibold text-cyan-300">
              <Shield className="h-4 w-4" />
              安全沙盒保證
            </div>
            AI 助理僅依據已驗證的證據回覆問題，無法直接執行系統指令或刪除檔案。你可以點下方快捷提問開始：
          </div>
        )}

        {messages.map((m) => (
          <div
            key={m.id}
            className={`flex ${m.role === "user" ? "justify-end" : "justify-start"}`}
          >
            <div
              className={`max-w-[88%] whitespace-pre-wrap rounded-2xl px-3.5 py-2.5 text-xs leading-relaxed ${
                m.role === "user"
                  ? "bg-cyan-600/90 text-white"
                  : "border border-slate-800 bg-slate-900/90 text-slate-200"
              }`}
            >
              {m.content}
            </div>
          </div>
        ))}
        {sending && (
          <div className="flex justify-start">
            <div className="rounded-2xl border border-slate-800 bg-slate-900/80 px-4 py-2 text-xs text-cyan-300">
              分析中...
            </div>
          </div>
        )}
        <div ref={endRef} />
      </div>

      <div className="border-t border-slate-800 p-4">
        <div className="mb-2.5 flex flex-wrap gap-1.5">
          {quickPrompts.map((p) => (
            <button
              key={p}
              onClick={() => handleSend(p)}
              className="rounded-full border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300 transition hover:border-cyan-500/50 hover:text-cyan-200"
            >
              {p}
            </button>
          ))}
        </div>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleSend();
          }}
          className="flex gap-2"
        >
          <input
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="詢問威脅原因、風險或復原方式..."
            className="flex-1 rounded-xl border border-slate-700 bg-slate-900/90 px-3.5 py-2 text-xs text-white placeholder-slate-500 outline-none focus:border-cyan-500"
          />
          <button
            type="submit"
            disabled={sending || !input.trim()}
            className="flex h-9 w-9 items-center justify-center rounded-xl bg-cyan-500 text-slate-950 transition hover:bg-cyan-400 disabled:opacity-40"
          >
            <Send className="h-4 w-4" />
          </button>
        </form>
      </div>
    </div>
  );
}
