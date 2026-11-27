import { Canvas, useFrame, useThree } from "@react-three/fiber";
import {
  AdditiveBlending,
  BufferAttribute,
  BufferGeometry,
  Color,
  LineBasicMaterial,
  PointsMaterial,
  type Group,
  type LineSegments,
  type Points,
} from "three";
import { useEffect, useMemo, useRef, useState } from "react";
import { useLocation } from "react-router";
import { onVerdictChange, verdictCache } from "../data/types";

const names = [
  "CreateFileW",
  "RegSetValueExW",
  "connect",
  "VirtualAlloc",
  "WriteFile",
  "CreateProcessW",
  "OpenProcess",
  "ReadFile",
];

type Mode = "hero" | "progress" | "benign" | "malicious" | "inconclusive" | "standard";

function Field({ mode }: { mode: Mode }) {
  const points = useRef<Points>(null);
  const pulses = useRef<Points>(null);
  const group = useRef<Group>(null);
  const lines = useRef<LineSegments>(null);
  const { pointer, viewport } = useThree();
  const count = typeof window !== "undefined" && window.innerWidth < 700 ? 72 : 210;

  const scene = useMemo(() => {
    const positions = new Float32Array(count * 3);
    const base = new Float32Array(count * 3);
    const colors = new Float32Array(count * 3);
    const linePositions: number[] = [];
    const links: [number, number][] = [];
    const teal = new Color("#4CA7A1");
    const accent =
      mode === "benign"
        ? new Color("#34D399")
        : mode === "malicious"
          ? new Color("#F43F5E")
          : mode === "inconclusive"
            ? new Color("#F59E0B")
            : new Color("#CEFEF1");

    for (let i = 0; i < count; i++) {
      let x: number;
      let y: number;
      let z: number;
      if (mode === "progress" && i < 72) {
        const column = i % 9;
        const lane = Math.floor(i / 9);
        x = -5.3 + column * 1.32 + (Math.random() - 0.5) * 0.18;
        y = 3.4 - lane * 0.96 + (Math.random() - 0.5) * 0.12;
        z = (column % 3) * -0.42;
      } else if (mode === "benign" && i < 110) {
        const column = i % 11;
        const row = Math.floor(i / 11);
        x = -5 + column;
        y = 3.2 - row * 0.68;
        z = Math.sin(column * 0.7) * 0.3;
      } else {
        const heroNode = mode === "hero" && i < 96;
        const angle = heroNode
          ? (Math.floor(i / 16) / 6) * Math.PI * 2 + Math.PI / 6
          : Math.random() * Math.PI * 2;
        const radius = heroNode ? 2.1 + (i % 16) * 0.075 : 2.8 + Math.random() * 8.5;
        x = Math.cos(angle) * radius;
        y = Math.sin(angle) * radius * (heroNode ? 0.9 : 0.62);
        z = heroNode ? Math.sin(i * 0.55) * 0.65 : (Math.random() - 0.5) * 5;
      }
      positions.set([x, y, z], i * 3);
      base.set([x, y, z], i * 3);
      const isStateAccent =
        (mode === "malicious" && i % 17 === 0) ||
        (mode === "inconclusive" && i % 13 === 0) ||
        (mode === "benign" && i % 11 === 0);
      const color = isStateAccent ? accent : teal;
      colors.set([color.r, color.g, color.b], i * 3);
      if (i > 0 && (i % 7 !== 0 || mode === "progress" || mode === "benign")) {
        const previous = i - 1;
        linePositions.push(
          base[previous * 3],
          base[previous * 3 + 1],
          base[previous * 3 + 2],
          x,
          y,
          z,
        );
        links.push([previous, i]);
      }
    }
    const pulsePositions = new Float32Array(15 * 3);
    return {
      positions,
      base,
      colors,
      linePositions: new Float32Array(linePositions),
      links,
      pulsePositions,
    };
  }, [count, mode]);

  const pointGeometry = useMemo(() => {
    const geometry = new BufferGeometry();
    geometry.setAttribute("position", new BufferAttribute(scene.positions, 3));
    geometry.setAttribute("color", new BufferAttribute(scene.colors, 3));
    return geometry;
  }, [scene]);
  const lineGeometry = useMemo(() => {
    const geometry = new BufferGeometry();
    geometry.setAttribute("position", new BufferAttribute(scene.linePositions, 3));
    return geometry;
  }, [scene]);
  const pulseGeometry = useMemo(() => {
    const geometry = new BufferGeometry();
    geometry.setAttribute("position", new BufferAttribute(scene.pulsePositions, 3));
    return geometry;
  }, [scene]);
  const pointMaterial = useMemo(
    () =>
      new PointsMaterial({
        vertexColors: true,
        size: 0.058,
        transparent: true,
        opacity: 0.75,
        blending: AdditiveBlending,
        depthWrite: false,
      }),
    [],
  );
  const lineMaterial = useMemo(
    () =>
      new LineBasicMaterial({
        color: "#4CA7A1",
        transparent: true,
        opacity: mode === "hero" ? 0.12 : 0.075,
        blending: AdditiveBlending,
      }),
    [mode],
  );
  const pulseMaterial = useMemo(
    () =>
      new PointsMaterial({
        color: "#CEFEF1",
        size: 0.07,
        transparent: true,
        opacity: 0.55,
        blending: AdditiveBlending,
        depthWrite: false,
      }),
    [],
  );

  useFrame((state, delta) => {
    if (!group.current || !points.current || !pulses.current) return;
    const time = state.clock.elapsedTime;
    group.current.rotation.z += delta * (mode === "hero" ? 0.012 : 0.003);
    group.current.rotation.y += delta * (mode === "hero" ? 0.018 : 0.006);
    group.current.position.x +=
      (pointer.x * viewport.width * 0.05 - group.current.position.x) * 0.025;
    group.current.position.y +=
      (pointer.y * viewport.height * 0.04 - group.current.position.y) * 0.025;

    const attr = points.current.geometry.attributes.position as BufferAttribute;
    const targetX = pointer.x * viewport.width * 0.5;
    const targetY = pointer.y * viewport.height * 0.5;
    for (let i = 0; i < count; i++) {
      const bx = scene.base[i * 3];
      const by = scene.base[i * 3 + 1];
      const dx = targetX - bx;
      const dy = targetY - by;
      const distance = Math.sqrt(dx * dx + dy * dy);
      const pull = distance < 2.15 ? (2.15 - distance) * 0.035 : 0;
      const stateDrift = mode === "malicious" && i % 17 === 0 ? Math.sin(time * 0.9 + i) * 0.16 : 0;
      attr.array[i * 3] = bx + dx * pull + stateDrift + Math.cos(time * 0.2 + i) * 0.012;
      attr.array[i * 3 + 1] = by + dy * pull + Math.sin(time * 0.35 + i) * 0.022;
    }
    attr.needsUpdate = true;

    const pulseAttr = pulses.current.geometry.attributes.position as BufferAttribute;
    for (let i = 0; i < 15; i++) {
      const link = scene.links[(i * 13) % scene.links.length];
      if (!link) continue;
      const t = (time * (0.15 + (i % 3) * 0.035) + i * 0.11) % 1;
      for (let axis = 0; axis < 3; axis++) {
        const start = scene.base[link[0] * 3 + axis];
        const end = scene.base[link[1] * 3 + axis];
        pulseAttr.array[i * 3 + axis] = start + (end - start) * t;
      }
    }
    pulseAttr.needsUpdate = true;
  });

  return (
    <group ref={group}>
      <lineSegments ref={lines} geometry={lineGeometry} material={lineMaterial} />
      <points ref={points} geometry={pointGeometry} material={pointMaterial} />
      <points ref={pulses} geometry={pulseGeometry} material={pulseMaterial} />
      <mesh rotation={[0, 0, Math.PI / 6]} visible={mode === "hero"}>
        <torusGeometry args={[2.72, 0.012, 3, 6]} />
        <meshBasicMaterial color="#4CA7A1" transparent opacity={0.2} />
      </mesh>
      <mesh rotation={[0, 0, Math.PI / 6]} scale={0.82} visible={mode === "hero"}>
        <torusGeometry args={[2.72, 0.008, 3, 6]} />
        <meshBasicMaterial color="#CEFEF1" transparent opacity={0.08} />
      </mesh>
    </group>
  );
}

export default function ConstellationBackground() {
  const { pathname } = useLocation();
  const [visible, setVisible] = useState(true);
  const [, bump] = useState(0);
  useEffect(() => onVerdictChange(() => bump((n) => n + 1)), []);
  const [cursor, setCursor] = useState({ x: -100, y: -100, active: false, name: names[0] });
  const timeout = useRef<number | undefined>(undefined);

  useEffect(() => {
    const onVisibility = () => setVisible(!document.hidden);
    const onMove = (event: globalThis.MouseEvent) => {
      window.clearTimeout(timeout.current);
      setCursor({
        x: event.clientX,
        y: event.clientY,
        active: true,
        name: names[Math.floor((event.clientX + event.clientY) / 95) % names.length],
      });
      timeout.current = window.setTimeout(
        () => setCursor((current) => ({ ...current, active: false })),
        750,
      );
    };
    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener("mousemove", onMove, { passive: true });
    return () => {
      document.removeEventListener("visibilitychange", onVisibility);
      window.removeEventListener("mousemove", onMove);
      window.clearTimeout(timeout.current);
    };
  }, []);

  let mode: Mode = "standard";
  if (pathname === "/dashboard") mode = "hero";
  else if (pathname.startsWith("/analysis/")) mode = "progress";
  else if (pathname.startsWith("/results/")) {
    const id = pathname.split("/").at(-1);
    const verdict = id ? verdictCache.get(id) : undefined;
    mode =
      verdict === "Benign"
        ? "benign"
        : verdict === "Inconclusive"
          ? "inconclusive"
          : verdict === "Malicious"
            ? "malicious"
            : "standard";
  }

  return (
    <div className={`constellation constellation-${mode}`} aria-hidden="true">
      {visible && (
        <Canvas camera={{ position: [0, 0, 8], fov: 58 }} dpr={[1, 1.5]}>
          <Field mode={mode} />
        </Canvas>
      )}
      <div className="constellation-vignette" />
      <div
        className={`cursor-spotlight ${cursor.active ? "active" : ""}`}
        style={{ transform: `translate3d(${cursor.x}px, ${cursor.y}px, 0)` }}
      />
    </div>
  );
}
