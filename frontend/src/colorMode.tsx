import {
  createContext,
  useCallback,
  useContext,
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
  colorMode: "dark",
  effectiveDark: true,
  toggleColorMode: () => undefined,
});

function readStoredMode(): ColorMode {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw === "light" || raw === "dark") {
      return raw;
    }
  } catch {
    // Ignore storage access restriction in restricted browsers
  }
  return "dark";
}

export function ColorModeProvider({ children }: { children: ReactNode }) {
  const [colorMode, setColorMode] = useState<ColorMode>(readStoredMode);

  const toggleColorMode = useCallback(() => {
    setColorMode((prev) => {
      const next: ColorMode = prev === "dark" ? "light" : "dark";
      try {
        window.localStorage.setItem(STORAGE_KEY, next);
      } catch {
        // Ignore storage errors
      }
      return next;
    });
  }, []);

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

export const useColorMode = (): ColorModeContextValue =>
  useContext(ColorModeContext);
