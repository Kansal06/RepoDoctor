declare module "three";
interface VantaEffect {
  destroy(): void;
  req: number;
  renderer?: { dispose(): void; forceContextLoss(): void } | null;
}
declare module "vanta/dist/vanta.cells.min" {
  type Start = (options: Record<string, unknown>) => VantaEffect;
  const file: Start | { default: Start };
  export default file;
}
