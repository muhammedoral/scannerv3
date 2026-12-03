import React, { useEffect, useRef } from "react";

interface RippleWave {
  x: number;
  y: number;
  radius: number;
  maxRadius: number;
  alpha: number;
  speed: number;
  lineWidth: number;
  hue: string;
}

interface HexPulse {
  x: number;
  y: number;
  radius: number;
  maxRadius: number;
  rotation: number;
  rotSpeed: number;
  alpha: number;
  hue: string;
}

interface LightSpark {
  x: number;
  y: number;
  prevX: number;
  prevY: number;
  vx: number;
  vy: number;
  alpha: number;
  decay: number;
  size: number;
  hue: string;
}

export const ObsidianBubbleWave: React.FC = () => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let animationFrameId = 0;

    const applySize = () => {
      const dpr = window.devicePixelRatio || 1;
      canvas.width = window.innerWidth * dpr;
      canvas.height = window.innerHeight * dpr;
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.scale(dpr, dpr);
    };

    applySize();

    const waves: RippleWave[] = [];
    const hexPulses: HexPulse[] = [];
    const sparks: LightSpark[] = [];

    let waveOriginX = window.innerWidth * 0.5;
    let waveOriginY = window.innerHeight * 0.5;
    let waveEnergy = 0;

    const drawHexagon = (
      x: number,
      y: number,
      radius: number,
      rotation: number,
    ) => {
      ctx.beginPath();
      for (let i = 0; i < 6; i++) {
        const angle = rotation + (Math.PI / 3) * i;
        const hx = x + Math.cos(angle) * radius;
        const hy = y + Math.sin(angle) * radius;
        if (i === 0) ctx.moveTo(hx, hy);
        else ctx.lineTo(hx, hy);
      }
      ctx.closePath();
    };

    const spawnEffect = (x: number, y: number) => {
      waveOriginX = x;
      waveOriginY = y;
      waveEnergy = 1.0;

      const maxR = Math.hypot(window.innerWidth, window.innerHeight) * 0.65;

      // 1) İç içe 3 sıvı cam şok dalgası
      const waveConfigs = [
        { radius: 4, speed: 7.8, alpha: 0.58, lineWidth: 2.2, hue: "56, 189, 248" },
        { radius: 0, speed: 5.5, alpha: 0.4, lineWidth: 1.5, hue: "129, 140, 248" },
        { radius: 0, speed: 3.9, alpha: 0.25, lineWidth: 1.0, hue: "52, 211, 153" },
      ];

      waveConfigs.forEach((cfg) => {
        waves.push({
          x,
          y,
          radius: cfg.radius,
          maxRadius: maxR,
          alpha: cfg.alpha,
          speed: cfg.speed,
          lineWidth: cfg.lineWidth,
          hue: cfg.hue,
        });
      });

      // 2) Tıklama merkezinde dönerek açılan siber altıgen sonar halkası
      hexPulses.push({
        x,
        y,
        radius: 10,
        maxRadius: 115,
        rotation: Math.random() * Math.PI,
        rotSpeed: 0.025,
        alpha: 0.72,
        hue: "56, 189, 248",
      });

      hexPulses.push({
        x,
        y,
        radius: 6,
        maxRadius: 72,
        rotation: Math.random() * Math.PI,
        rotSpeed: -0.032,
        alpha: 0.55,
        hue: "167, 139, 250",
      });

      // 3) Dalga yönünde saçılan ince fiber-optik ışık kıvılcımları
      const sparkHues = ["56, 189, 248", "167, 139, 250", "52, 211, 153", "224, 242, 254"];
      for (let i = 0; i < 16; i++) {
        const angle = (Math.PI * 2 * i) / 16 + (Math.random() - 0.5) * 0.35;
        const velocity = 2.8 + Math.random() * 5.2;
        sparks.push({
          x,
          y,
          prevX: x,
          prevY: y,
          vx: Math.cos(angle) * velocity,
          vy: Math.sin(angle) * velocity,
          alpha: 0.85 + Math.random() * 0.15,
          decay: 0.022 + Math.random() * 0.018,
          size: 1.1 + Math.random() * 1.4,
          hue: sparkHues[Math.floor(Math.random() * sparkHues.length)],
        });
      }
    };

    const onPointerDown = (e: PointerEvent) => {
      spawnEffect(e.clientX, e.clientY);
    };

    window.addEventListener("resize", applySize);
    window.addEventListener("pointerdown", onPointerDown, { passive: true });

    const render = () => {
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      ctx.clearRect(0, 0, vw, vh);

      // Arka plan sıvı dalgalanma alanı ve nokta matrisi deformasyonu
      if (waveEnergy > 0.005) {
        const pulseRadius = 280 + (1 - waveEnergy) * 440;
        const bgGrad = ctx.createRadialGradient(
          waveOriginX,
          waveOriginY,
          0,
          waveOriginX,
          waveOriginY,
          pulseRadius,
        );
        bgGrad.addColorStop(0, `rgba(56, 189, 248, ${0.15 * waveEnergy})`);
        bgGrad.addColorStop(0.45, `rgba(99, 102, 241, ${0.08 * waveEnergy})`);
        bgGrad.addColorStop(1, "rgba(0, 0, 0, 0)");
        ctx.fillStyle = bgGrad;
        ctx.fillRect(0, 0, vw, vh);

        const spacing = 44;
        for (let gx = spacing; gx < vw; gx += spacing) {
          for (let gy = spacing; gy < vh; gy += spacing) {
            const dx = gx - waveOriginX;
            const dy = gy - waveOriginY;
            const dist = Math.hypot(dx, dy);
            const waveFront = (1 - waveEnergy) * 780;
            const band = Math.abs(dist - waveFront);

            if (band < 75) {
              const intensity = (1 - band / 75) * waveEnergy;
              const displace = Math.sin((dist - waveFront) * 0.08) * 6 * intensity;
              const px = gx + (dx / (dist || 1)) * displace;
              const py = gy + (dy / (dist || 1)) * displace;

              ctx.beginPath();
              ctx.arc(px, py, 1.2 + intensity * 2.0, 0, Math.PI * 2);
              ctx.fillStyle = `rgba(148, 215, 255, ${0.42 * intensity})`;
              ctx.fill();
            }
          }
        }

        waveEnergy *= 0.968;
      }

      // Sıvı şok dalgaları
      for (let i = waves.length - 1; i >= 0; i--) {
        const w = waves[i];
        w.radius += w.speed;
        w.speed *= 0.992;
        w.alpha *= 0.965;

        if (w.alpha < 0.01 || w.radius > w.maxRadius) {
          waves.splice(i, 1);
          continue;
        }

        const ringGrad = ctx.createRadialGradient(
          w.x,
          w.y,
          Math.max(0, w.radius - 18),
          w.x,
          w.y,
          w.radius + 10,
        );
        ringGrad.addColorStop(0, `rgba(${w.hue}, 0)`);
        ringGrad.addColorStop(0.7, `rgba(${w.hue}, ${w.alpha * 0.35})`);
        ringGrad.addColorStop(1, `rgba(${w.hue}, 0)`);

        ctx.beginPath();
        ctx.arc(w.x, w.y, w.radius + 10, 0, Math.PI * 2);
        ctx.fillStyle = ringGrad;
        ctx.fill();

        ctx.beginPath();
        ctx.arc(w.x, w.y, w.radius, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(${w.hue}, ${w.alpha})`;
        ctx.lineWidth = w.lineWidth;
        ctx.stroke();
      }

      // Dönen altıgen sonar darbeleri
      for (let i = hexPulses.length - 1; i >= 0; i--) {
        const h = hexPulses[i];
        h.radius += (h.maxRadius - h.radius) * 0.095;
        h.rotation += h.rotSpeed;
        h.alpha *= 0.935;

        if (h.alpha < 0.015) {
          hexPulses.splice(i, 1);
          continue;
        }

        drawHexagon(h.x, h.y, h.radius, h.rotation);
        ctx.strokeStyle = `rgba(${h.hue}, ${h.alpha})`;
        ctx.lineWidth = 1.2;
        ctx.stroke();
      }

      // Fiber optik kıvılcım izleri
      for (let i = sparks.length - 1; i >= 0; i--) {
        const s = sparks[i];
        s.prevX = s.x;
        s.prevY = s.y;
        s.x += s.vx;
        s.y += s.vy;
        s.vx *= 0.945;
        s.vy *= 0.945;
        s.alpha -= s.decay;

        if (s.alpha <= 0.02) {
          sparks.splice(i, 1);
          continue;
        }

        ctx.beginPath();
        ctx.moveTo(s.prevX, s.prevY);
        ctx.lineTo(s.x, s.y);
        ctx.strokeStyle = `rgba(${s.hue}, ${s.alpha})`;
        ctx.lineWidth = s.size;
        ctx.lineCap = "round";
        ctx.stroke();

        ctx.beginPath();
        ctx.arc(s.x, s.y, s.size * 0.7, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(255, 255, 255, ${s.alpha * 0.9})`;
        ctx.fill();
      }

      animationFrameId = requestAnimationFrame(render);
    };

    render();

    return () => {
      cancelAnimationFrame(animationFrameId);
      window.removeEventListener("resize", applySize);
      window.removeEventListener("pointerdown", onPointerDown);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      style={{
        position: "fixed",
        inset: 0,
        width: "100vw",
        height: "100vh",
        pointerEvents: "none",
        zIndex: 1,
      }}
    />
  );
};