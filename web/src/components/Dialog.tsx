import { createContext, use, useCallback, useEffect, useId, useMemo, useRef, useState, type ReactNode } from 'react';
import { IconCheck, IconClose, IconInfected } from './icons';
import { Button } from './ui';

interface DialogProps {
  title: ReactNode;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  variant?: 'modal' | 'drawer';
}

/**
 * Modal dialog on top of the native element, which provides the focus trap,
 * Escape handling and an inert background.
 */
export function Dialog({ title, onClose, children, footer, variant = 'modal' }: DialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();

  useEffect(() => {
    const opener = document.activeElement;
    const el = ref.current;
    el?.showModal();
    return () => {
      el?.close();
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
    };
  }, []);

  return (
    <dialog
      ref={ref}
      className={`dialog dialog-${variant}`}
      aria-labelledby={titleId}
      onCancel={(e) => {
        if (e.target !== e.currentTarget) return;
        e.preventDefault();
        onClose();
      }}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="dialog-box">
        <div className="dialog-head">
          <h2 id={titleId}>{title}</h2>
          <button type="button" className="icon-btn" aria-label="Close" onClick={onClose}>
            <IconClose />
          </button>
        </div>
        <div className="dialog-body">{children}</div>
        {footer && <div className="dialog-foot">{footer}</div>}
      </div>
    </dialog>
  );
}

interface ConfirmOptions {
  title: string;
  body: ReactNode;
  action: string;
  danger?: boolean;
}

interface Toast {
  id: number;
  tone: 'success' | 'error';
  text: string;
}

interface Feedback {
  confirm: (options: ConfirmOptions) => Promise<boolean>;
  toast: (text: string, tone?: Toast['tone']) => void;
}

const Context = createContext<Feedback | null>(null);

export function useFeedback(): Feedback {
  const ctx = use(Context);
  if (!ctx) throw new Error('FeedbackProvider is missing');
  return ctx;
}

export function FeedbackProvider({ children }: { children: ReactNode }) {
  const [pending, setPending] = useState<(ConfirmOptions & { resolve: (ok: boolean) => void }) | null>(null);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const nextId = useRef(1);
  const region = useRef<HTMLDivElement>(null);

  // As a popover the region joins the top layer; showing it again moves it
  // above a dialog that was opened in the meantime.
  useEffect(() => {
    const el = region.current;
    if (!el) return;
    if (el.matches(':popover-open')) el.hidePopover();
    if (toasts.length > 0) el.showPopover();
  }, [toasts]);

  const dismiss = useCallback((id: number) => setToasts((list) => list.filter((t) => t.id !== id)), []);

  const value = useMemo<Feedback>(
    () => ({
      confirm: (options) => new Promise((resolve) => setPending({ ...options, resolve })),
      toast: (text, tone = 'success') => {
        const id = nextId.current++;
        setToasts((list) => [...list.slice(-3), { id, text, tone }]);
        window.setTimeout(() => dismiss(id), tone === 'error' ? 10_000 : 5_000);
      },
    }),
    [dismiss],
  );

  const settle = (ok: boolean) => {
    pending?.resolve(ok);
    setPending(null);
  };

  return (
    <Context value={value}>
      {children}
      {pending && (
        <Dialog
          title={pending.title}
          onClose={() => settle(false)}
          footer={
            <>
              <Button onClick={() => settle(false)}>Cancel</Button>
              <Button variant={pending.danger ? 'danger' : 'primary'} onClick={() => settle(true)}>
                {pending.action}
              </Button>
            </>
          }
        >
          {pending.body}
        </Dialog>
      )}
      <div ref={region} className="toasts" popover="manual" role="status" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className={`toast toast-${t.tone}`}>
            {t.tone === 'error' ? <IconInfected /> : <IconCheck />}
            <span className="verbatim">{t.text}</span>
            <button type="button" className="icon-btn" aria-label="Dismiss" onClick={() => dismiss(t.id)}>
              <IconClose size={14} />
            </button>
          </div>
        ))}
      </div>
    </Context>
  );
}
