import { useId, useState } from 'react';
import { HelpCircle } from 'lucide-react';

interface InfoTooltipProps {
  text: string;
  label?: string;
  align?: 'left' | 'center' | 'right';
}

export function InfoTooltip({
  text,
  label = 'More information',
  align = 'center',
}: InfoTooltipProps) {
  const [open, setOpen] = useState(false);
  const tooltipId = useId();

  const positionClass =
    align === 'left'
      ? 'left-0'
      : align === 'right'
      ? 'right-0'
      : 'left-1/2 -translate-x-1/2';

  return (
    <span
      className="relative inline-flex items-center align-middle"
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
    >
      <button
        type="button"
        aria-label={label}
        aria-describedby={open ? tooltipId : undefined}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onClick={(e) => {
          e.stopPropagation();
          setOpen((prev) => !prev);
        }}
        className="inline-flex items-center justify-center rounded-full p-0.5 text-[#5E7368] hover:text-emerald-700 dark:text-[#6B8578] dark:hover:text-emerald-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500 transition-colors"
      >
        <HelpCircle className="h-3.5 w-3.5" />
      </button>

      {open && (
        <span
          id={tooltipId}
          role="tooltip"
          className={`pointer-events-none absolute bottom-full mb-2 z-50 w-64 rounded-md border border-[#CBD7D1] bg-[#0B1410] px-3 py-2 text-[11px] font-normal leading-relaxed text-[#ECFDF5] shadow-lg dark:border-[#243B30] dark:bg-[#101C16] dark:text-[#E6F4EC] ${positionClass}`}
        >
          {text}
        </span>
      )}
    </span>
  );
}
