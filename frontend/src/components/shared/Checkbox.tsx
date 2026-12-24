import { Check } from "lucide-react";

interface Props {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label?: string;
  className?: string;
}

export default function Checkbox({
  checked,
  onChange,
  label,
  className = "",
}: Props) {
  return (
    <label
      className={`inline-flex items-center gap-2 cursor-pointer select-none ${className}`}
    >
      <button
        type="button"
        role="checkbox"
        aria-checked={checked}
        onClick={() => onChange(!checked)}
        className={`
          w-4 h-4 flex items-center justify-center
          transition-all duration-[var(--transition-fast)]
          focus-visible:ring-2 focus-visible:ring-[var(--color-primary)]/30 focus-visible:outline-none
          ${
            checked
              ? "bg-[var(--color-primary)] border-[var(--color-primary)]"
              : "bg-transparent ghost-border hover:border-[var(--color-text-muted)]"
          }
        `}
        style={{ borderRadius: 0 }}
      >
        {checked && <Check size={12} className="text-[var(--color-bg)]" />}
      </button>
      {label && (
        <span className="text-sm text-[var(--color-text)]">{label}</span>
      )}
    </label>
  );
}
