import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { Theme } from "@astryxdesign/core/theme";
import { defaultThemeSlug, themes } from "./astryx-themes";

type ColorMode = "light" | "dark";
const STORAGE_KEY = "ui.color_mode";

interface ColorModeContextValue {
  colorMode: ColorMode;
  effectiveDark: boolean;
  toggleColorMode: () => void;
}

const ColorModeContext = createContext<ColorModeContextValue>({
  colorMode: "light",
  effectiveDark: false,
  toggleColorMode: () => undefined,
});

function readStoredMode(): ColorMode | null {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw === "light" || raw === "dark") {
      return raw;
    }
  } catch {
    // Ignore storage access restriction in restricted browsers
  }
  return null;
}

function readSystemMode(): ColorMode {
  if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
    return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  return "light";
}

export function ColorModeProvider({ children }: { children: ReactNode }) {
  const [storedOverride, setStoredOverride] = useState<ColorMode | null>(readStoredMode);
  const [systemMode, setSystemMode] = useState<ColorMode>(readSystemMode);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
      return;
    }
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = (event: MediaQueryListEvent) => {
      setSystemMode(event.matches ? "dark" : "light");
    };
    media.addEventListener("change", onChange);
    return () => media.removeEventListener("change", onChange);
  }, []);

  const colorMode: ColorMode = storedOverride ?? systemMode;

  const toggleColorMode = useCallback(() => {
    setStoredOverride((prev) => {
      const current = prev ?? systemMode;
      const next: ColorMode = current === "dark" ? "light" : "dark";
      try {
        window.localStorage.setItem(STORAGE_KEY, next);
      } catch {
        // Ignore storage errors
      }
      return next;
    });
  }, [systemMode]);

  const value = useMemo(
    () => ({
      colorMode,
      effectiveDark: colorMode === "dark",
      toggleColorMode,
    }),
    [colorMode, toggleColorMode],
  );

  return (
    <ColorModeContext value={value}>
      <Theme theme={themes[defaultThemeSlug]} mode={colorMode}>
        {children}
      </Theme>
    </ColorModeContext>
  );
}

export function usePrefersReducedMotion(): boolean {
  const [reduced, setReduced] = useState<boolean>(() => {
    if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
      return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    }
    return false;
  });

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
      return;
    }
    const media = window.matchMedia("(prefers-reduced-motion: reduce)");
    const onChange = (event: MediaQueryListEvent) => {
      setReduced(event.matches);
    };
    media.addEventListener("change", onChange);
    return () => media.removeEventListener("change", onChange);
  }, []);

  return reduced;
}

export const useColorMode = (): ColorModeContextValue =>
  useContext(ColorModeContext);
