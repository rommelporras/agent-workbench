import type { Page } from "@playwright/test";

export function findLowContrastText(page: Page, selector: string) {
  return page.evaluate((selector) => {
    type RGB = [number, number, number];
    const canvas = document.createElement("canvas");
    canvas.width = canvas.height = 1;
    const context = canvas.getContext("2d", { willReadFrequently: true })!;

    function composite(color: string, background: RGB): RGB {
      context.clearRect(0, 0, 1, 1);
      context.fillStyle = color;
      context.fillRect(0, 0, 1, 1);
      const [red, green, blue, opacity] = context.getImageData(0, 0, 1, 1).data;
      const alpha = opacity / 255;
      return [
        red * alpha + background[0] * (1 - alpha),
        green * alpha + background[1] * (1 - alpha),
        blue * alpha + background[2] * (1 - alpha),
      ];
    }

    function luminance(color: RGB): number {
      const [red, green, blue] = color.map((value) => {
        const channel = value / 255;
        return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
      });
      return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
    }

    const failures: string[] = [];
    for (const element of document.querySelectorAll<HTMLElement>(selector)) {
      if (!element.checkVisibility() || element.matches(":disabled") || !element.textContent?.trim()) continue;
      const backgrounds: string[] = [];
      for (let parent: HTMLElement | null = element; parent; parent = parent.parentElement) {
        backgrounds.unshift(getComputedStyle(parent).backgroundColor);
      }
      const background = backgrounds.reduce<RGB>((base, color) => composite(color, base), [255, 255, 255]);
      const foreground = composite(getComputedStyle(element).color, background);
      const lighter = Math.max(luminance(foreground), luminance(background));
      const darker = Math.min(luminance(foreground), luminance(background));
      const ratio = (lighter + 0.05) / (darker + 0.05);
      if (ratio < 4.5) failures.push(`${element.textContent.trim().slice(0, 42)} (${ratio.toFixed(2)}:1)`);
    }
    return failures;
  }, selector);
}
