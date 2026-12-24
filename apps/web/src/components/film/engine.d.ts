export type FilmVerdict = "bad" | "warn" | "calm" | "";

export interface Film {
  /** Play from the start with one of the built-in stories. */
  play(sample: number): void;
  /**
   * Mirror the checker's state. Takes an index into SAMPLES (-1 for anything else), never text:
   * a visitor's own message must not reach the 3D scene.
   */
  live(phase: "idle" | "check" | "done", verdict: FilmVerdict, sample: number): void;
  dispose(): void;
}

/** Resolves to null when WebGL is unavailable or `signal` was aborted; the page then stays static. */
export function createFilm(fontFamily: string, signal: AbortSignal): Promise<Film | null>;
