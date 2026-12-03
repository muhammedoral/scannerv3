import React, { useEffect, useRef } from 'react';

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

interface GlassBubble {
  x: number;
  y: number;
  radius: number;
  vy: number;
  vx: number;
  wobblePhase: number;
  wobbleSpeed: number;
  alpha: number;
  life: number;
  maxLife: number;
  tint: string;
}

export const ObsidianBubbleWave: React.FC = () => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animationFrameId: number;
    let width = (canvas.width = window.innerWidth * window.devicePixelRatio);
    let height = (canvas.height = window.innerHeight * window.devicePixelRatio);
    ctx.scale(window.devicePixelRatio, window.devicePixelRatio);

    const waves: RippleWave[] = [];
    const bubbles: GlassBubble[] = [];

    // Arka plan dalgalanma merkezi ve enerjisi
    let waveOriginX = window.innerWidth * 0.5;
    let waveOriginY = window.innerHeight * 0.5;
    let waveEnergy = 0;

    const handleResize = () => {
      if (!canvas) return;
      const dpr = window.devicePixelRatio || 1;
      width = canvas.width = window.innerWidth * dpr;
      height = canvas.height = window.innerHeight * dpr;
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.scale(dpr, dpr);
    };

    const spawnEffect = (x: number, y: number) => {
      waveOriginX = x;
      waveOriginY = y;
      waveEnergy = 1.0;

      const maxR = Math.hypot(window.innerWidth, window.innerHeight) * 0.65;

      // 1) İç içe 3 sıvı cam şok dalgası
      const waveConfigs = [
        { delayRadius: 4, speed: 7.5, alpha: 0.55, lineWidth: 2.2, hue: '56, 189, 248' },   // Buz mavisi
        { delayRadius: 0, speed: 5.4, alpha: 0.38, lineWidth: 1.5, hue: '129, 140, 248' },  // İndigo cam
        { delayRadius: 0, speed: 3.8, alpha: 0.24, lineWidth: 1.0, hue: '52, 211, 153' },   // Zümrüt yansıma
      ];

      waveConfigs.forEach((cfg) => {
        waves.push({
          x,
          y,
          radius: cfg.delayRadius,
          maxRadius: maxR,
          alpha: cfg.alpha,
          speed: cfg.speed,
          lineWidth: cfg.lineWidth,
          hue: cfg.hue,
        });
      });

      // 2) Tıklama noktasından yükselen 18 adet 3D yansımalı cam baloncuk
      const tints = ['125, 211, 252', '165, 180, 252', '110, 231, 183', '224, 242, 254'];
      for (let i = 0; i < 18; i++) {
        const angle = Math.random() * Math.PI * 2;
        const spread = Math.random() * 28;
        bubbles.push({
          x: x + Math.cos(angle) * spread,
          y: y + Math.sin(angle) * spread,
          radius: 3.5 + Math.random() * 11,
          vy: -(1.1 + Math.random() * 2.4),
          vx: (Math.random() - 0.5) * 0.9,
          wobblePhase: Math.random() * Math.PI * 2,
          wobbleSpeed: 0.04 + Math.random() * 0.05,
          alpha: 0.75 + Math.random() * 0.25,
          life: 0,
          maxLife: 75 + Math.random() * 65,
          tint: tints[Math.floor(Math.random() * tints.length)],
        });
      }
    };

    const onPointerDown = (e: PointerEvent) => {
      spawnEffect(e.clientX, e.clientY);
    };

    window.addEventListener('resize', handleResize);
    window.addEventListener('pointerdown', onPointerDown, { passive: true });

    let time = 0;
    const render = () => {
      time += 0.02;
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      ctx.clearRect(0, 0, vw, vh);

      // Arka plan sıvı dalgalanma alanı (tıklayınca canlanır)
      if (waveEnergy > 0.005) {
        const pulseRadius = 260 + (1 - waveEnergy) * 420;
        const bgGrad = ctx.createRadialGradient(
          waveOriginX,
          waveOriginY,
          0,
          waveOriginX,
          waveOriginY,
          pulseRadius
        );
        bgGrad.addColorStop(0, `rgba(56, 189, 248, ${0.14 * waveEnergy})`);
        bgGrad.addColorStop(0.45, `rgba(99, 102, 241, ${0.07 * waveEnergy})`);
        bgGrad.addColorStop(1, 'rgba(0, 0, 0, 0)');
        ctx.fillStyle = bgGrad;
        ctx.fillRect(0, 0, vw, vh);

        // Arka plandaki mikro cam noktaların dalga geçişiyle parlaması
        const spacing = 46;
        for (let gx = spacing; gx < vw; gx += spacing) {
          for (let gy = spacing; gy < vh; gy += spacing) {
            const dx = gx - waveOriginX;
            const dy = gy - waveOriginY;
            const dist = Math.hypot(dx, dy);
            const waveFront = (1 - waveEnergy) * 750;
            const band = Math.abs(dist - waveFront);

            if (band < 70) {
              const intensity = (1 - band / 70) * waveEnergy;
              const displace = Math.sin((dist - waveFront) * 0.08) * 5 * intensity;
              const px = gx + (dx / (dist || 1)) * displace;
              const py = gy + (dy / (dist || 1)) * displace;

              ctx.beginPath();
              ctx.arc(px, py, 1.2 + intensity * 1.8, 0, Math.PI * 2);
              ctx.fillStyle = `rgba(148, 215, 255, ${0.38 * intensity})`;
              ctx.fill();
            }
          }
        }

        waveEnergy *= 0.968;
      }

      // Şok dalgalarını çiz
      for (let i = waves.length - 1; i >= 0; i--) {
        const w = waves[i];
        w.radius += w.speed;
        w.speed *= 0.992;
        w.alpha *= 0.965;

        if (w.alpha < 0.01 || w.radius > w.maxRadius) {
          waves.splice(i, 1);
          continue;
        }

        // Dalga halesi (yumuşak ışık bandı)
        const ringGrad = ctx.createRadialGradient(
          w.x,
          w.y,
          Math.max(0, w.radius - 18),
          w.x,
          w.y,
          w.radius + 10
        );
        ringGrad.addColorStop(0, `rgba(${w.hue}, 0)`);
        ringGrad.addColorStop(0.7, `rgba(${w.hue}, ${w.alpha * 0.35})`);
        ringGrad.addColorStop(1, `rgba(${w.hue}, 0)`);

        ctx.beginPath();
        ctx.arc(w.x, w.y, w.radius + 10, 0, Math.PI * 2);
        ctx.fillStyle = ringGrad;
        ctx.fill();

        // İnce keskin cam dalga çizgisi
        ctx.beginPath();
        ctx.arc(w.x, w.y, w.radius, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(${w.hue}, ${w.alpha})`;
        ctx.lineWidth = w.lineWidth;
        ctx.stroke();
      }

      // 3D Cam Baloncukları çiz
      for (let i = bubbles.length - 1; i >= 0; i--) {
        const b = bubbles[i];
        b.life += 1;
        b.wobblePhase += b.wobbleSpeed;
        b.x += b.vx + Math.sin(b.wobblePhase + time) * 0.65;
        b.y += b.vy;
        b.radius += 0.035;

        const progress = b.life / b.maxLife;
        const currentAlpha = b.alpha * (1 - progress * progress);

        if (b.life >= b.maxLife || currentAlpha <= 0.01) {
          bubbles.splice(i, 1);
          continue;
        }

        // Baloncuk gövdesi (şeffaf cam küre)
        const bGrad = ctx.createRadialGradient(
          b.x - b.radius * 0.3,
          b.y - b.radius * 0.3,
          b.radius * 0.1,
          b.x,
          b.y,
          b.radius
        );
        bGrad.addColorStop(0, `rgba(255, 255, 255, ${0.45 * currentAlpha})`);
        bGrad.addColorStop(0.55, `rgba(${b.tint}, ${0.14 * currentAlpha})`);
        bGrad.addColorStop(0.9, `rgba(${b.tint}, ${0.42 * currentAlpha})`);
        bGrad.addColorStop(1, `rgba(255, 255, 255, ${0.15 * currentAlpha})`);

        ctx.beginPath();
        ctx.arc(b.x, b.y, b.radius, 0, Math.PI * 2);
        ctx.fillStyle = bGrad;
        ctx.fill();

        // Baloncuk dış cam çerçevesi
        ctx.strokeStyle = `rgba(${b.tint}, ${0.55 * currentAlpha})`;
        ctx.lineWidth = 0.9;
        ctx.stroke();

        // Sol üst parlak cam yansıması (specular glint)
        ctx.beginPath();
        ctx.arc(
          b.x - b.radius * 0.34,
          b.y - b.radius * 0.34,
          b.radius * 0.24,
          0,
          Math.PI * 2
        );
        ctx.fillStyle = `rgba(255, 255, 255, ${0.75 * currentAlpha})`;
        ctx.fill();
      }

      animationFrameId = requestAnimationFrame(render);
    };

    render();

    return () => {
      cancelAnimationFrame(animationFrameId);
      window.removeEventListener('resize', handleResize);
      window.removeEventListener('pointerdown', onPointerDown);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      style={{
        position: 'fixed',
        inset: 0,
        width: '100vw',
        height: '100vh',
        pointerEvents: 'none',
        zIndex: 1,
      }}
    />
  );
};