import { Folder } from 'lucide-react';
import cmakeIcon from '../assets/tech-icons/cmake.svg';
import csharpIcon from '../assets/tech-icons/csharp.svg';
import elixirIcon from '../assets/tech-icons/elixir.svg';
import flutterIcon from '../assets/tech-icons/flutter.svg';
import godotIcon from '../assets/tech-icons/godot.svg';
import gradleIcon from '../assets/tech-icons/gradle.svg';
import mavenIcon from '../assets/tech-icons/maven.svg';
import nodejsIcon from '../assets/tech-icons/nodejs.svg';
import pythonIcon from '../assets/tech-icons/python.svg';
import rustIcon from '../assets/tech-icons/rust.svg';
import scalaIcon from '../assets/tech-icons/scala.svg';
import swiftIcon from '../assets/tech-icons/swift.svg';
import unityIcon from '../assets/tech-icons/unity.svg';
import unrealIcon from '../assets/tech-icons/unreal.svg';
import zigIcon from '../assets/tech-icons/zig.svg';
import type { Ecosystem } from '../types';

export type TechStackId = Ecosystem;

export interface TechStackMeta {
  id: TechStackId;
  label: string;
  icon: string;
  /** Monochrome dark SVGs that need brightness inversion on dark surfaces. */
  invertInDark?: boolean;
}

export const TECH_STACK_ORDER: readonly TechStackId[] = [
  'node',
  'rust',
  'python',
  'java-gradle',
  'java-maven',
  'cpp-cmake',
  'dotnet',
  'swift',
  'zig',
  'scala',
  'elixir',
  'flutter',
  'unity',
  'godot',
  'unreal',
] as const;

export const TECH_STACK_META: Record<TechStackId, TechStackMeta> = {
  node: { id: 'node', label: 'Node.js / 前端', icon: nodejsIcon },
  rust: { id: 'rust', label: 'Rust', icon: rustIcon },
  python: { id: 'python', label: 'Python', icon: pythonIcon },
  'java-gradle': { id: 'java-gradle', label: 'Java / Gradle', icon: gradleIcon },
  'java-maven': { id: 'java-maven', label: 'Java / Maven', icon: mavenIcon },
  'cpp-cmake': { id: 'cpp-cmake', label: 'C/C++ (CMake)', icon: cmakeIcon },
  dotnet: { id: 'dotnet', label: 'C# / .NET', icon: csharpIcon },
  swift: { id: 'swift', label: 'Swift (SPM)', icon: swiftIcon },
  zig: { id: 'zig', label: 'Zig', icon: zigIcon },
  scala: { id: 'scala', label: 'Scala (sbt)', icon: scalaIcon },
  elixir: { id: 'elixir', label: 'Elixir (Mix)', icon: elixirIcon },
  flutter: { id: 'flutter', label: 'Flutter / Dart', icon: flutterIcon },
  unity: { id: 'unity', label: 'Unity', icon: unityIcon },
  godot: { id: 'godot', label: 'Godot', icon: godotIcon },
  unreal: { id: 'unreal', label: 'Unreal Engine', icon: unrealIcon, invertInDark: true },
};

/** Maps any backend ecosystem tag, rule ID, or category string to a canonical 15-stack key. */
export function resolveTechStack(raw: string): TechStackId | null {
  const v = raw.trim().toLowerCase();
  if (!v) return null;

  if (v in TECH_STACK_META) {
    return v as TechStackId;
  }

  if (v.startsWith('rust-') || v === 'cargo') return 'rust';
  if (v.startsWith('maven-') || v.includes('maven')) return 'java-maven';
  if (v.startsWith('gradle-') || v.includes('gradle')) return 'java-gradle';
  if (v.startsWith('cmake-') || v.includes('cmake')) return 'cpp-cmake';
  if (v.startsWith('dotnet-') || v.includes('csharp') || v.includes('dotnet')) return 'dotnet';
  if (v.startsWith('swift-') || v.includes('swift')) return 'swift';
  if (v.startsWith('zig-') || v.includes('zig')) return 'zig';
  if (v.startsWith('scala-') || v.includes('scala') || v.includes('sbt')) return 'scala';
  if (v.startsWith('elixir-') || v.includes('elixir') || v.includes('mix')) return 'elixir';
  if (v.startsWith('flutter-') || v.includes('flutter') || v.includes('dart')) return 'flutter';
  if (v.startsWith('unity-') || v.includes('unity')) return 'unity';
  if (v.startsWith('godot-') || v.includes('godot')) return 'godot';
  if (v.startsWith('unreal-') || v.includes('unreal')) return 'unreal';
  if (
    v.startsWith('python-') ||
    v.includes('python') ||
    v.includes('venv') ||
    v.includes('pycache') ||
    v.includes('pytest') ||
    v.includes('mypy') ||
    v.includes('ruff')
  ) {
    return 'python';
  }
  if (
    v.startsWith('node-') ||
    v.startsWith('next-') ||
    v.startsWith('nuxt-') ||
    v.startsWith('svelte-') ||
    v.startsWith('turbo-') ||
    v.startsWith('parcel-') ||
    v.startsWith('angular-') ||
    v.startsWith('vite-') ||
    v.includes('node') ||
    v === 'next'
  ) {
    return 'node';
  }
  return null;
}

export function getTechStackLabel(stack: string): string {
  const id = resolveTechStack(stack);
  return id ? TECH_STACK_META[id].label : stack;
}

export type TechIconProps = {
  stack: string;
  size?: 14 | 15 | 16;
  title?: string;
  className?: string;
};

export function TechIcon({ stack, size = 14, title, className = '' }: TechIconProps) {
  const id = resolveTechStack(stack);
  if (!id) {
    return (
      <span className={`inline-flex shrink-0 items-center ${className}`} title={title}>
        <Folder size={size} className="text-muted" aria-hidden="true" />
      </span>
    );
  }

  const meta = TECH_STACK_META[id];
  const darkClass = meta.invertInDark ? ' rs-tech-icon-invert-dark' : '';
  return (
    <img
      src={meta.icon}
      width={size}
      height={size}
      alt=""
      aria-hidden={title ? undefined : true}
      title={title}
      draggable={false}
      className={`rs-tech-icon${darkClass}${className ? ` ${className}` : ''}`}
      style={{ width: size, height: size }}
    />
  );
}

export type TechChipProps = {
  stack?: string;
  label: string;
  title?: string;
  mono?: boolean;
  className?: string;
};

/** Antigravity-style neutral file/directory capsule: color lives strictly in the 14px tech icon. */
export function TechChip({ stack, label, title, mono = false, className = '' }: TechChipProps) {
  return (
    <span className={`rs-tech-chip${className ? ` ${className}` : ''}`} title={title ?? label}>
      {stack && <TechIcon stack={stack} size={14} />}
      <span className={`truncate${mono ? ' font-mono' : ''}`}>{label}</span>
    </span>
  );
}
