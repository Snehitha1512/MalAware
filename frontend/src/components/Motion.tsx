import {
  useEffect,
  useRef,
  useState,
  type CSSProperties,
  type MouseEvent,
  type ReactNode,
} from "react";

export function TiltCard({
  children,
  className = "",
}: {
  children: ReactNode;
  className?: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const move = (e: MouseEvent<HTMLDivElement>) => {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const r = e.currentTarget.getBoundingClientRect();
    const x = (e.clientX - r.left) / r.width - 0.5;
    const y = (e.clientY - r.top) / r.height - 0.5;
    e.currentTarget.style.setProperty("--rx", `${-y * 7}deg`);
    e.currentTarget.style.setProperty("--ry", `${x * 9}deg`);
    e.currentTarget.style.setProperty("--mx", `${(x + 0.5) * 100}%`);
    e.currentTarget.style.setProperty("--my", `${(y + 0.5) * 100}%`);
  };
  const leave = () => {
    if (ref.current) {
      ref.current.style.setProperty("--rx", "0deg");
      ref.current.style.setProperty("--ry", "0deg");
    }
  };
  return (
    <div
      ref={ref}
      onMouseMove={move}
      onMouseLeave={leave}
      className={`tilt-card glass ${className}`}
    >
      {children}
    </div>
  );
}

export function MagneticButton({
  children,
  className = "",
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement>) {
  const ref = useRef<HTMLButtonElement>(null);
  const move = (e: MouseEvent<HTMLButtonElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    e.currentTarget.style.transform = `translate(${(e.clientX - r.left - r.width / 2) * 0.09}px, ${(e.clientY - r.top - r.height / 2) * 0.09}px)`;
  };
  return (
    <button
      ref={ref}
      onMouseMove={move}
      onMouseLeave={() => ref.current && (ref.current.style.transform = "")}
      className={`primary-btn ${className}`}
      {...props}
    >
      {children}
    </button>
  );
}

export function RollingNumber({ value, suffix = "" }: { value: number; suffix?: string }) {
  const [cycle, setCycle] = useState(0);
  const [visible, setVisible] = useState(false);
  const ref = useRef<HTMLSpanElement>(null);
  const run = () => {
    setVisible(true);
    setCycle((current) => current + 1);
  };
  useEffect(run, [value]);
  useEffect(() => {
    const io = new IntersectionObserver(([entry]) => {
      if (entry.isIntersecting) run();
    });
    if (ref.current) io.observe(ref.current);
    return () => io.disconnect();
  }, [value]);
  const formatted = value.toLocaleString();
  const digitCount = formatted.replace(/\D/g, "").length;
  let digitIndex = 0;
  return (
    <span
      ref={ref}
      onMouseEnter={run}
      className={`rolling-number ${visible ? "is-visible" : ""}`}
      aria-label={`${formatted}${suffix}`}
    >
      {formatted.split("").map((character, index) => {
        if (!/\d/.test(character))
          return (
            <span className="number-separator" key={`${character}-${index}`}>
              {character}
            </span>
          );
        const position = digitIndex++;
        const digit = Number(character);
        return (
          <span className="digit-window" key={`${cycle}-${index}`} aria-hidden="true">
            <span
              className="digit-strip"
              style={
                {
                  "--roll": `-${digit + 10}em`,
                  "--roll-delay": `${position * 45}ms`,
                  "--roll-duration": `${720 + (digitCount - position) * 22}ms`,
                } as CSSProperties
              }
            >
              {"01234567890123456789".split("").map((number, stripIndex) => (
                <span key={stripIndex}>{number}</span>
              ))}
            </span>
          </span>
        );
      })}
      {suffix && <span className="number-suffix">{suffix}</span>}
    </span>
  );
}
