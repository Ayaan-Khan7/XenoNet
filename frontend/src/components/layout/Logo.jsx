export function Logo({ size = 32, withTitle = true }) {
  return (
    <span className="flex items-center gap-2.5">
      <img src="/xenonet.svg" alt="" width={size} height={size} />
      {withTitle && <span className="text-xl font-bold tracking-tight text-white">XenoNet</span>}
    </span>
  );
}
