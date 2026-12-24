import { ChevronLeft, ChevronRight } from "lucide-react";

interface Props {
  page: number;
  pages: number;
  onPageChange: (page: number) => void;
}

export default function Pagination({ page, pages, onPageChange }: Props) {
  if (pages <= 1) return null;

  const range: number[] = [];
  const start = Math.max(1, page - 2);
  const end = Math.min(pages, page + 2);
  for (let i = start; i <= end; i++) range.push(i);

  const btnBase =
    "px-3 py-1.5 text-xs tracking-wider uppercase transition-all duration-[var(--transition-fast)] focus-visible:ring-1 focus-visible:ring-[var(--color-primary)]/50 focus-visible:outline-none border border-transparent";

  return (
    <div
      className="flex items-center justify-center gap-1 mt-4"
      style={{ fontFamily: "var(--font-display)" }}
    >
      <button
        onClick={() => onPageChange(page - 1)}
        disabled={page <= 1}
        className={`${btnBase} flex items-center gap-1 text-[var(--color-text-dim)] hover:bg-[var(--color-surface-hover)] hover:text-[var(--color-text)] hover:border-[var(--color-border)] disabled:opacity-30 disabled:cursor-not-allowed`}
        style={{ borderRadius: 0 }}
      >
        <ChevronLeft size={14} />
        PREV
      </button>
      {start > 1 && (
        <>
          <button
            onClick={() => onPageChange(1)}
            className={`${btnBase} text-[var(--color-text-dim)] hover:bg-[var(--color-surface-hover)] hover:border-[var(--color-border)]`}
            style={{ borderRadius: 0 }}
          >
            1
          </button>
          {start > 2 && (
            <span className="px-1 text-[var(--color-text-muted)]">...</span>
          )}
        </>
      )}
      {range.map((p) => (
        <button
          key={p}
          onClick={() => onPageChange(p)}
          className={`${btnBase} ${
            p === page
              ? "bg-[var(--color-primary)]/10 text-[var(--color-primary)] font-medium border-[var(--color-primary)]/30"
              : "text-[var(--color-text-dim)] hover:bg-[var(--color-surface-hover)] hover:border-[var(--color-border)]"
          }`}
          style={{ borderRadius: 0 }}
        >
          {p}
        </button>
      ))}
      {end < pages && (
        <>
          {end < pages - 1 && (
            <span className="px-1 text-[var(--color-text-muted)]">...</span>
          )}
          <button
            onClick={() => onPageChange(pages)}
            className={`${btnBase} text-[var(--color-text-dim)] hover:bg-[var(--color-surface-hover)] hover:border-[var(--color-border)]`}
            style={{ borderRadius: 0 }}
          >
            {pages}
          </button>
        </>
      )}
      <button
        onClick={() => onPageChange(page + 1)}
        disabled={page >= pages}
        className={`${btnBase} flex items-center gap-1 text-[var(--color-text-dim)] hover:bg-[var(--color-surface-hover)] hover:text-[var(--color-text)] hover:border-[var(--color-border)] disabled:opacity-30 disabled:cursor-not-allowed`}
        style={{ borderRadius: 0 }}
      >
        NEXT
        <ChevronRight size={14} />
      </button>
    </div>
  );
}
