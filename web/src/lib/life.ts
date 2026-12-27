import { blend, bow, brace, GROUND, lie, nose, point, sit, sleep, stand, type Pose } from './rig.ts';

/**
 * What the hound is doing: it follows a scent along the ground while Snaphound
 * works, barks and growls at a finding, keeps guard at ease over clean
 * backups, sits and waits while nothing is connected, and otherwise patrols.
 */
export type Mood = 'sniff' | 'bark' | 'calm' | 'wait' | 'idle';

const poses = { stand, point, brace, sit, lie, sleep, nose, bow };
type PoseName = keyof typeof poses;

/** One thing the hound does for a while. */
interface Act {
  pose: PoseName;
  /** Seconds it lasts. */
  time: number;
  /** How hard the tail wags, 0 to 1. */
  wag?: number;
  /** Goes somewhere: how far from its place, in body lengths. */
  stroll?: number;
  /** Extra tilt of the head. */
  look?: number;
  bark?: boolean;
  growl?: boolean;
  sniff?: boolean;
  yawn?: boolean;
}

/** What a mood is made of. After the first act it picks from the rest, never the same twice in a row. */
const acts: Record<Mood, Act[]> = {
  calm: [
    { pose: 'stand', time: 3, wag: 0.35 },
    { pose: 'stand', time: 1.6, stroll: -1.5 },
    { pose: 'sit', time: 6 },
    { pose: 'nose', time: 2.6, sniff: true, stroll: -0.8 },
    { pose: 'stand', time: 2.4, look: -18, sniff: true },
    { pose: 'lie', time: 8 },
    { pose: 'lie', time: 2.4, look: -14, yawn: true },
    { pose: 'sleep', time: 9 },
    { pose: 'bow', time: 1.7, wag: 0.3 },
  ],
  idle: [
    { pose: 'stand', time: 3 },
    { pose: 'stand', time: 1.6, stroll: -2.2 },
    { pose: 'nose', time: 3, sniff: true, stroll: -1 },
    { pose: 'stand', time: 2.4, look: -18, sniff: true },
    { pose: 'sit', time: 6 },
    { pose: 'point', time: 2.6 },
  ],
  wait: [
    { pose: 'sit', time: 3, wag: 0.2 },
    { pose: 'sit', time: 2.4, look: -15 },
    { pose: 'stand', time: 1.6, stroll: 0.9 },
    { pose: 'sit', time: 2, look: 9 },
    { pose: 'lie', time: 6 },
  ],
  bark: [
    { pose: 'brace', time: 1.5, bark: true },
    { pose: 'brace', time: 3.6, growl: true },
    { pose: 'brace', time: 1, bark: true },
    { pose: 'point', time: 3 },
    { pose: 'stand', time: 1.2, stroll: -0.9 },
  ],
  sniff: [{ pose: 'nose', time: 1.2, sniff: true, wag: 0.4 }],
};

/** Everything that is drawn. x is the way along the ground in units of the drawing. */
export interface Frame {
  pose: Pose;
  x: number;
  /** 1 looks to the right, -1 to the left, between them it turns. */
  facing: number;
  /** 0 to 1, the sound of a bark. */
  woof: number;
  /** 0 to 1, the breath at the nose. */
  puff: number;
}

/** The pose for people who asked for less motion. */
export function still(mood: Mood): Pose {
  return mood === 'sniff' ? nose : mood === 'bark' ? { ...brace, jaw: 22, head: -8 } : mood === 'wait' ? sit : stand;
}

const BODY = 230;
const STRIDE = 24;
const near = (from: number, to: number, dt: number, tau: number) => from + (to - from) * (1 - Math.exp(-dt / tau));

export class Life {
  mood: Mood;
  /** Where it belongs, and how far it may go: the ends of the ground. */
  home: number;
  min: number;
  max: number;
  /** The pointer in front of the hound, in units of the drawing, if it is close. */
  pointer: { x: number; y: number } | null = null;

  x: number;
  private goal: number;
  private dir = 1;
  private facing = 1;
  private speed = 0;
  private step = 0;
  private now = 0;
  private act: Act;
  private left: number;
  private index = 0;
  private pose: Pose;
  private look = 0;
  private wag = 0;
  private wagPhase = 0;
  private blinkAt = 2;
  private earAt = 3;
  private random: () => number;

  constructor(mood: Mood, home: number, min = home, max = home, random: () => number = Math.random) {
    this.mood = mood;
    this.home = this.x = this.goal = home;
    this.min = min;
    this.max = max;
    this.random = random;
    this.act = acts[mood][0]!;
    this.left = this.act.time;
    this.pose = poses[this.act.pose];
  }

  setMood(mood: Mood) {
    if (mood === this.mood) return;
    this.mood = mood;
    this.begin(0);
  }

  /** The ground or the place on it changed. jump puts the hound there instead of letting it walk. */
  setPlace(home: number, min: number, max: number, jump = false) {
    const moved = Math.abs(home - this.home) > 1;
    this.home = home;
    this.min = min;
    this.max = max;
    if (jump) {
      this.x = this.goal = home;
    } else if (moved && this.mood !== 'sniff') {
      this.begin(0);
      this.goal = home;
    }
    this.goal = Math.min(max, Math.max(min, this.goal));
    this.x = Math.min(max, Math.max(min, this.x));
  }

  private begin(index: number) {
    const list = acts[this.mood];
    this.index = index;
    this.act = list[index]!;
    this.left = this.act.time * (0.8 + this.random() * 0.5);
    if (this.mood === 'sniff') {
      // Along the whole ground, always on towards the farther end.
      const room = this.max - this.min;
      const right = this.max - this.x > this.x - this.min;
      this.goal = right ? this.max - room * 0.15 * this.random() : this.min + room * 0.15 * this.random();
    } else {
      // Without room on one side it goes to the other.
      const way = (this.act.stroll ?? 0) * BODY;
      const free = way > 0 ? this.max - this.home : this.home - this.min;
      const goal = this.home + (free < Math.abs(way) / 2 ? -way : way);
      this.goal = Math.min(this.max, Math.max(this.min, goal));
    }
  }

  private next() {
    const n = acts[this.mood].length;
    // Rounds of barking keep their order, everything else is mixed.
    if (n === 1 || this.mood === 'bark') return this.begin((this.index + 1) % n);
    this.begin((this.index + 1 + Math.floor(this.random() * (n - 1))) % n);
  }

  /** Moves on by dt seconds. */
  tick(dt: number): Frame {
    dt = Math.min(dt, 0.05);
    this.now += dt;
    const t = this.now;
    const sin = (hz: number, shift = 0) => Math.sin((t * hz + shift) * Math.PI * 2);

    const away = this.goal - this.x;
    const walking = Math.abs(away) > 2;
    if (!walking) this.left -= dt;
    if (this.left <= 0) this.next();
    const { act } = this;

    // Walking: slow behind the nose, a trot over a long way.
    const slow = act.pose === 'nose';
    const top = walking ? (slow ? 95 : Math.min(620, Math.max(150, Math.abs(away) * 1.7))) : 0;
    this.speed = near(this.speed, top, dt, walking ? 0.16 : 0.07);
    if (walking) {
      this.dir = Math.sign(away);
      // It gets up and turns first, and then goes.
      const up = Math.abs(this.pose.chest.y - (slow ? nose : stand).chest.y) < 16;
      if (!up) this.speed = 0;
      else if (this.facing * this.dir > 0.3) this.x += this.dir * Math.min(this.speed * dt, Math.abs(away));
    } else if (this.goal === this.home) {
      this.dir = 1;
    }
    this.facing += Math.sign(this.dir - this.facing) * Math.min(Math.abs(this.dir - this.facing), dt * 9);
    const gait = Math.min(1, this.speed / 90);
    const stride = STRIDE + Math.min(26, this.speed * 0.045);
    this.step = (this.step + (this.speed * dt * 0.6) / (2 * stride)) % 1;

    // The pose underneath, then what moves on top of it.
    const upright = walking && act.pose !== 'nose' ? stand : poses[act.pose];
    this.pose = blend(this.pose, upright, 1 - Math.exp(-dt / (act.pose === 'sleep' || act.pose === 'lie' ? 0.32 : 0.17)));
    const p = blend(this.pose, this.pose, 0);
    const low = act.pose === 'sleep' && !walking;

    // Breathing never stops; a dog that sniffs breathes fast.
    const breath = sin(low ? 0.28 : act.sniff ? 1.1 : 0.42);
    p.breath = breath;
    p.chest.y -= breath * 1.2;

    if (gait > 0.02) {
      const order = [0.25, 0, 0.75, 0.5];
      p.paws = p.paws.map((paw, i) => {
        const at = (this.step + order[i]!) % 1;
        const swing = at > 0.6;
        const k = swing ? (at - 0.6) / 0.4 : at / 0.6;
        return {
          x: paw.x + gait * (swing ? -stride + 2 * stride * (0.5 - Math.cos(k * Math.PI) / 2) : stride - 2 * stride * k),
          y: paw.y - (swing ? gait * Math.sin(k * Math.PI) * (13 + this.speed * 0.012) : 0),
        };
      }) as Pose['paws'];
      const bob = Math.sin(this.step * Math.PI * 4);
      p.hip.y += gait * bob * 2.6;
      p.chest.y -= gait * bob * 2.6;
      p.neck += gait * bob * 2;
      p.ear += gait * bob * 7;
    }

    // The head follows the pointer, unless there is work to do.
    let look = act.look ?? 0;
    if (this.pointer && !slow && !low && !act.bark && !walking) {
      const dx = this.pointer.x * this.facing;
      const angle = (Math.atan2(this.pointer.y, Math.max(40, Math.abs(dx))) * 180) / Math.PI;
      look = Math.min(26, Math.max(-34, angle));
    }
    this.look = near(this.look, look, dt, 0.18);
    p.head += this.look;
    p.neck += this.look * 0.25;
    if (!low) {
      p.head += sin(0.13) * 2.4 + sin(0.31, 0.3) * 1.2;
      p.neck += sin(0.17, 0.4) * 1.6;
    }

    let puff = 0;
    if (act.sniff) {
      // Quick breaths in bursts, and the nose goes to and fro.
      const burst = Math.max(0, sin(0.45));
      p.head += sin(3.4) * 3.2 * burst + sin(0.3) * 5;
      p.reach += sin(3.4) * 1.6 * burst;
      p.neck += sin(0.3, 0.2) * 3;
      puff = burst * (0.5 + 0.5 * sin(3.4));
    }

    let woof = 0;
    if (act.bark && !walking) {
      const beat = (act.time - this.left) % 0.5;
      woof = beat >= 0 && beat < 0.22 ? Math.sin((beat / 0.22) * Math.PI) : 0;
      p.jaw += woof * 24;
      p.head -= woof * 15;
      p.reach += woof * 6;
      p.ear -= woof * 16;
      p.chest.y -= woof * 7;
      p.chest.x += woof * 4;
    }
    if (act.growl && !walking) {
      // The lips go up and the whole head trembles.
      const k = Math.min(1, (act.time - this.left) / 0.3, Math.max(0, this.left) / 0.3);
      p.jaw += Math.max(0, k) * (8 + sin(9) * 1.2);
      p.head += k * (4 + sin(13) * 0.7);
      p.lid = Math.max(p.lid, 0.2 * k);
    }
    if (act.yawn) {
      const k = Math.max(0, Math.sin(Math.min(1, Math.max(0, 1 - this.left / act.time)) * Math.PI));
      p.jaw += k * 27;
      p.lid = Math.max(p.lid, k);
      p.ear += k * 8;
    }

    this.wag = near(this.wag, act.wag ?? 0.04, dt, 0.25);
    this.wagPhase += dt * (this.mood === 'bark' ? 7 : 1.1 + this.wag * 2.6);
    p.tail += Math.sin(this.wagPhase * Math.PI * 2) * (3 + this.wag * 20);
    p.curl += Math.sin(this.wagPhase * Math.PI * 2 - 0.9) * (1 + this.wag * 9);
    if (!walking && this.wag > 0.6) p.hip.x += Math.sin(this.wagPhase * Math.PI * 2) * 1.6;

    // Now and then it blinks and shakes an ear.
    if (t > this.blinkAt + 0.16) this.blinkAt = t + 1.6 + this.random() * 4;
    else if (t > this.blinkAt) p.lid = Math.max(p.lid, Math.sin(((t - this.blinkAt) / 0.16) * Math.PI));
    if (t > this.earAt + 0.42) this.earAt = t + 2.5 + this.random() * 5;
    else if (t > this.earAt) p.ear += Math.sin(((t - this.earAt) / 0.42) * Math.PI * 3) * 9;

    p.paws.forEach((paw) => (paw.y = Math.min(paw.y, GROUND - 12)));
    return { pose: p, x: this.x, facing: this.facing, woof, puff };
  }
}
