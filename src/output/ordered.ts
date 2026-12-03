export interface OrderedEmitter<Item> {
  /** Accepts an item; emits it and any that follow without a gap once its turn comes. */
  push(index: number, item: Item): void;
  /** Emits everything still held back, in index order, skipping the gaps. */
  flush(): void;
}

/** Buffers items that arrive out of order and releases them by index, 0 upwards. */
export function createOrderedEmitter<Item>(emit: (item: Item) => void): OrderedEmitter<Item> {
  const pending = new Map<number, Item>();
  let nextIndex = 0;
  return {
    push(index, item) {
      pending.set(index, item);
      let ready = pending.get(nextIndex);
      while (ready !== undefined) {
        pending.delete(nextIndex);
        emit(ready);
        nextIndex += 1;
        ready = pending.get(nextIndex);
      }
    },
    flush() {
      const indexes = [...pending.keys()].sort((first, second) => first - second);
      for (const index of indexes) {
        const item = pending.get(index);
        pending.delete(index);
        if (item !== undefined) {
          emit(item);
        }
      }
    },
  };
}
