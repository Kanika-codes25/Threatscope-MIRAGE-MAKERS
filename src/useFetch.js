import { useEffect, useState } from "react";

export default function useFetch(load, key) {
  const [state, setState] = useState({});

  useEffect(() => {
    let active = true;
    setState({});
    load()
      .then((data) => active && setState({ data }))
      .catch((err) => active && setState({ error: err.message }));
    return () => { active = false; };
  }, [key]);

  return state;
}
