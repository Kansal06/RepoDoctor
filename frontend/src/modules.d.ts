declare module "three";
interface VantaEffect {
  destroy(): void;
  renderer?: { dispose(): void; forceContextLoss(): void } | null;
}
declare module "vanta/dist/vanta.net.min" {
  type Start = (options: Record<string, unknown>) => VantaEffect;
  const file: Start | { default: Start };
  export default file;
}
