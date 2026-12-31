// mood is "idle", "thinking" or "talking"
export default function Mascot({ mood }) {
  return (
    <svg viewBox="0 0 120 120" className={`mascot ${mood} mx-auto h-28 w-28`} role="img" aria-label={`Raksha is ${mood}`}>
      <g className="body">
        <path d="M60 8 104 24v34c0 28-19 45-44 54C35 103 16 86 16 58V24Z" fill="#23192d" />
        <g className="eyes" fill="#fff">
          <circle cx="43" cy="50" r="10" />
          <circle cx="77" cy="50" r="10" />
          <g className="pupils" fill="#0d6e63">
            <circle cx="43" cy="51" r="5" />
            <circle cx="77" cy="51" r="5" />
          </g>
        </g>
        <ellipse className="mouth" cx="60" cy="78" rx="12" ry="3" fill="#fff" />
      </g>
    </svg>
  );
}
