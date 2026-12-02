/** Motion tokens (seconds). Ordinary UI motion stays under ~0.6s; transform + opacity only. */
export const dur = { micro: 0.15, normal: 0.22, page: 0.32 } as const;
export const ease = [0.22, 1, 0.36, 1] as const;
export const fadeUp = { hidden: { opacity: 0, y: 8 }, show: { opacity: 1, y: 0, transition: { duration: dur.page, ease } } };
export const stagger = { hidden: {}, show: { transition: { staggerChildren: 0.05 } } };
export const drawer = { initial: { x: 40, opacity: 0 }, animate: { x: 0, opacity: 1, transition: { duration: dur.normal, ease } }, exit: { x: 40, opacity: 0, transition: { duration: dur.micro } } };
export const modal = { initial: { opacity: 0, scale: 0.97 }, animate: { opacity: 1, scale: 1, transition: { duration: dur.normal, ease } }, exit: { opacity: 0, scale: 0.97, transition: { duration: dur.micro } } };
